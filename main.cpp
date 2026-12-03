#include <iostream>
#include <iomanip>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/errno.h>
#include <linux/ptrace.h>
#include <sys/user.h>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

int main(int argc, char* argv[]) {
    std::string policy = "fifo";
    int max_pages = 10;
    bool verbose = false;
    bool quiet = false;

    int tracee_arg = argc;
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];

        if (arg == "--") {
            tracee_arg = i + 1;
            break;
        }
        if (arg == "-p") {
            if (++i >= argc) {
                std::cerr << "-p requires fifo, lru, clock, or lfu\n";
                return 1;
            }
            policy = argv[i];
            if (policy != "fifo" && policy != "lru" &&
                policy != "clock" && policy != "lfu") {
                std::cerr << "Invalid policy: " << policy << '\n';
                return 1;
            }
        } else if (arg == "-n") {
            if (++i >= argc) {
                std::cerr << "-n requires a page count\n";
                return 1;
            }
            char *end = nullptr;
            long value = std::strtol(argv[i], &end, 10);
            if (*argv[i] == '\0' || *end != '\0' || value < 1) {
                std::cerr << "Invalid page allocation: " << argv[i] << '\n';
                return 1;
            }
            max_pages = static_cast<int>(value);
        } else if (arg == "-v") {
            verbose = true;
        } else if (arg == "-q") {
            quiet = true;
        } else if (arg == "-h" || arg == "--help") {
            std::cout << "Usage: ./vmtrace [-p fifo|lru|clock|lfu] [-n NNNN] [-v|-q]"
                         " executable [tracee arguments...]\n";
            return 0;
        } else if (arg[0] == '-') {
            std::cerr << "Unknown vmtrace option: " << arg << '\n';
            return 1;
        } else {
            tracee_arg = i;
            break;
        }
    }

    if (quiet && verbose) {
        std::cerr << "-v and -q cannot be used together\n";
        return 1;
    }

    (void)policy;
    (void)max_pages;

    std::vector<char*> tracee_args;
    if (tracee_arg < argc) {
        for (int i = tracee_arg; i < argc; ++i)
            tracee_args.push_back(argv[i]);
    } else {
        char short_loop[] = "./short-loop";
        tracee_args.push_back(short_loop);
    }
    tracee_args.push_back(nullptr);

    pid_t ch_pid = fork();
    if (ch_pid == 0) {
        // Tell parent to trace this process
        ptrace(static_cast<__ptrace_request>(PTRACE_TRACEME), getpid(), nullptr, nullptr);
        raise(SIGSTOP); // stop myself so the parent can start tracing
        execvp(tracee_args[0], tracee_args.data());
        perror("execvp");
        _exit(1);
    } else {
        // Wait for the child to stop before starting instruction tracing
        int status;
        if (waitpid(ch_pid, &status, 0) == -1) {
            perror("waitpid before tracing");
            return 1;
        }
        if (ptrace((__ptrace_request) PTRACE_SETOPTIONS, ch_pid, nullptr,
                   (void*)(uintptr_t)PTRACE_O_TRACESYSGOOD) == -1) {
            perror("PTRACE_SETOPTIONS");
            return 1;
        }

        // Start executing the child one instruction at a time.
        if (ptrace((__ptrace_request) PTRACE_SINGLESTEP, ch_pid, nullptr, nullptr) == -1) {
            perror("PTRACE_SINGLESTEP");
            return 1;
        }
        
        // Continue executing in the while loop.
        std::uint64_t previous_page = 0;
        bool have_previous_page = false;
        std::uint64_t memory_references = 0;
        while (true) {
            pid_t who = waitpid(ch_pid, &status, 0);
            if (who == -1) {
                perror("waitpid while tracing");
                break;
            }
            if (WIFEXITED(status) || WIFSIGNALED(status))
                break;
            if (!WIFSTOPPED(status))
                continue;

            user_regs_struct regs;
            if (ptrace((__ptrace_request) PTRACE_GETREGS, ch_pid, nullptr, &regs) == -1) {
                perror("PTRACE_GETREGS");
                break;
            }

            ++memory_references;
            std::uint64_t virtual_page_num = regs.rip >> PAGE_SHIFT;
            bool page_changed = !have_previous_page ||
                                virtual_page_num != previous_page;

            if (!quiet) {
                if (verbose) {
                    std::cout << '[' << memory_references << "/0] at "
                              << std::hex << regs.rip;
                    if (page_changed)
                        std::cout << " Page " << virtual_page_num;
                    std::cout << std::dec << '\n';
                } else if (page_changed) {
                    std::cout << '[' << memory_references << "/0] at "
                              << std::hex << regs.rip
                              << " Page " << virtual_page_num
                              << std::dec << '\n';
                }
            }

            previous_page = virtual_page_num;
            have_previous_page = true;

            if (ptrace((__ptrace_request) PTRACE_SINGLESTEP, ch_pid, nullptr, nullptr) == -1) {
                perror("PTRACE_SINGLESTEP");
                break;
            }
        }
        std::cout << std::dec << "From Parent" << std::endl;
    }
    return 0;
}
