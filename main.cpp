#include <iostream>
#include <iomanip>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/errno.h>
#include <linux/ptrace.h>
#include <sys/user.h>
#include <cstdint>

int main(int argc, char* argv[]) {
    pid_t ch_pid = fork();
    if (ch_pid == 0) {
        // Tell parent to trace this process
        ptrace(static_cast<__ptrace_request>(PTRACE_TRACEME), getpid(), nullptr, nullptr);
        raise(SIGSTOP); // stop myself so the parent can start tracing
        char short_loop[] = "./short-loop";
        char *args[] = {short_loop, NULL};
        execvp(args[0], args);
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

            // Displays the hex of the address from rip. 
            std::cout << std::hex << std::uppercase << regs.rip << '\n';

            // Gathers the virtual page number location
            std::uint64_t virtual_page_num = regs.rip >> PAGE_SHIFT;

            std::cout << "Virtual: " << virtual_page_num << '\n';

            if (ptrace((__ptrace_request) PTRACE_SINGLESTEP, ch_pid, nullptr, nullptr) == -1) {
                perror("PTRACE_SINGLESTEP");
                break;
            }
        }
        std::cout << std::dec << "From Parent" << std::endl;
    }
    return 0;
}
