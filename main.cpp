#include <iostream>
#include <iomanip>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <linux/ptrace.h>
#include <sys/user.h>

#include <cstdint>
#include <climits>
#include <cstdlib>
#include <deque>
#include <list>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

class PagePolicy {
public:
    explicit PagePolicy(int capacity) : capacity_(capacity) {}
    virtual ~PagePolicy() = default;

    virtual bool reference(std::uint64_t page) = 0;

protected:
    int capacity_;
};

class FIFO : public PagePolicy {
public:
    explicit FIFO(int capacity) : PagePolicy(capacity) {}

    bool reference(std::uint64_t page) override {
        if (resident_.find(page) != resident_.end())
            return false;
        if (frames_.size() == static_cast<std::size_t>(capacity_)) {
            resident_.erase(frames_.front());
            frames_.pop_front();
        }
        frames_.push_back(page);
        resident_.insert(page);
        return true;
    }

private:
    std::deque<std::uint64_t> frames_;
    std::unordered_set<std::uint64_t> resident_;
};

class LRU : public PagePolicy {
public:
    explicit LRU(int capacity) : PagePolicy(capacity) {}

    bool reference(std::uint64_t page) override {
        auto found = recent_.find(page);
        if (found != recent_.end()) {
            frame_order_.splice(frame_order_.begin(), frame_order_, found->second);
            return false;
        }
        if (frame_order_.size() == static_cast<std::size_t>(capacity_)) {
            std::uint64_t least_recent = frame_order_.back();
            frame_order_.pop_back();
            recent_.erase(least_recent);
        }
        frame_order_.push_front(page);
        recent_[page] = frame_order_.begin();
        return true;
    }

private:
    using PageList = std::list<std::uint64_t>;
    PageList frame_order_;
    std::unordered_map<std::uint64_t, PageList::iterator> recent_;
};

class Clock : public PagePolicy {
public:
    explicit Clock(int capacity) : PagePolicy(capacity), frames_(capacity), used_(capacity, false) {}

    bool reference(std::uint64_t page) override {
        for (int i = 0; i < capacity_; ++i) {
            if (resident_.find(frames_[i]) != resident_.end() && frames_[i] == page) {
                used_[i] = true;
                return false;
            }
        }

        while (true) {
            if (frames_[hand_] == 0 && resident_.find(0) == resident_.end()) {
                frames_[hand_] = page;
                used_[hand_] = true;
                resident_.insert(page);
                hand_ = (hand_ + 1) % capacity_;
                return true;
            }
            if (!used_[hand_]) {
                resident_.erase(frames_[hand_]);
                frames_[hand_] = page;
                used_[hand_] = true;
                resident_.insert(page);
                hand_ = (hand_ + 1) % capacity_;
                return true;
            }
            used_[hand_] = false;
            hand_ = (hand_ + 1) % capacity_;
        }
    }

private:
    std::vector<std::uint64_t> frames_;
    std::vector<bool> used_;
    std::unordered_set<std::uint64_t> resident_;
    int hand_ = 0;
};

class LFU : public PagePolicy {
public:
    explicit LFU(int capacity) : PagePolicy(capacity) {}

    bool reference(std::uint64_t page) override {
        auto found = frequencies_.find(page);
        if (found != frequencies_.end()) {
            ++found->second;
            return false;
        }

        if (frequencies_.size() == static_cast<std::size_t>(capacity_)) {
            std::uint64_t least_used = 0;
            unsigned long least_count = ULONG_MAX;
            unsigned long oldest_reference = ULONG_MAX;
            for (const auto &entry : frequencies_) {
                if (entry.second < least_count ||
                    (entry.second == least_count && last_reference_[entry.first] < oldest_reference)) {
                    least_used = entry.first;
                    least_count = entry.second;
                    oldest_reference = last_reference_[entry.first];
                }
            }
            frequencies_.erase(least_used);
            last_reference_.erase(least_used);
        }

        frequencies_[page] = 1;
        last_reference_[page] = ++reference_count_;
        return true;
    }

private:
    std::unordered_map<std::uint64_t, unsigned long> frequencies_;
    std::unordered_map<std::uint64_t, unsigned long> last_reference_;
    unsigned long reference_count_ = 0;
};

static void print_usage() {
    std::cout << "Usage: ./vmtrace [-p fifo|lru|clock|lfu] [-n NNNN] [-v|-q]"
                 " executable [tracee arguments...]\n";
}

int main(int argc, char *argv[]) {
    std::string policy_name = "fifo";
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
            policy_name = argv[i];
            if (policy_name != "fifo" && policy_name != "lru" &&
                policy_name != "clock" && policy_name != "lfu") {
                std::cerr << "Invalid policy: " << policy_name << '\n';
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
            print_usage();
            return 0;
        } else if (arg[0] == '-') {
            std::cerr << "Unknown vmtrace option: " << arg << '\n';
            print_usage();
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

    std::vector<char *> tracee_args;
    if (tracee_arg < argc) {
        for (int i = tracee_arg; i < argc; ++i)
            tracee_args.push_back(argv[i]);
    } else {
        static char short_loop[] = "./short-loop";
        tracee_args.push_back(short_loop);
    }
    tracee_args.push_back(nullptr);

    PagePolicy *policy = nullptr;
    if (policy_name == "fifo")
        policy = new FIFO(max_pages);
    else if (policy_name == "lru")
        policy = new LRU(max_pages);
    else if (policy_name == "clock")
        policy = new Clock(max_pages);
    else
        policy = new LFU(max_pages);

    pid_t child = fork();
    if (child == -1) {
        perror("fork");
        delete policy;
        return 1;
    }
    if (child == 0) {
        if (ptrace(static_cast<__ptrace_request>(PTRACE_TRACEME), 0, nullptr, nullptr) == -1) {
            perror("PTRACE_TRACEME");
            _exit(1);
        }
        raise(SIGSTOP);
        execvp(tracee_args[0], tracee_args.data());
        perror("execvp");
        _exit(1);
    }

    int status;
    if (waitpid(child, &status, 0) == -1) {
        perror("waitpid before tracing");
        delete policy;
        return 1;
    }
    if (ptrace(static_cast<__ptrace_request>(PTRACE_SETOPTIONS), child, nullptr,
               reinterpret_cast<void *>(PTRACE_O_TRACESYSGOOD)) == -1) {
        perror("PTRACE_SETOPTIONS");
        delete policy;
        return 1;
    }
    if (ptrace(static_cast<__ptrace_request>(PTRACE_SINGLESTEP), child, nullptr, nullptr) == -1) {
        perror("PTRACE_SINGLESTEP");
        delete policy;
        return 1;
    }

    std::uint64_t memory_references = 0;
    std::uint64_t page_faults = 0;
    std::uint64_t previous_page = 0;
    bool have_previous_page = false;

    while (true) {
        pid_t who = waitpid(child, &status, 0);
        if (who == -1) {
            perror("waitpid while tracing");
            break;
        }
        if (WIFEXITED(status) || WIFSIGNALED(status))
            break;
        if (!WIFSTOPPED(status))
            continue;

        user_regs_struct regs;
        if (ptrace(static_cast<__ptrace_request>(PTRACE_GETREGS), child, nullptr, &regs) == -1) {
            perror("PTRACE_GETREGS");
            break;
        }

        ++memory_references;
        std::uint64_t virtual_address = regs.rip;
        std::uint64_t page_number = virtual_address >> PAGE_SHIFT;
        bool page_changed = !have_previous_page || page_number != previous_page;
        bool fault = policy->reference(page_number);
        if (fault)
            ++page_faults;

        if (quiet) {
            if (fault)
                std::cout << "Page Fault #" << page_faults
                          << " at " << std::hex << page_number << std::dec << '\n';
        } else if (verbose) {
            std::cout << '[' << memory_references << '/' << page_faults << "] at "
                      << std::hex << std::uppercase << virtual_address;
            if (page_changed)
                std::cout << " Page " << page_number;
            std::cout << std::nouppercase << std::dec << '\n';
        } else if (page_changed) {
            std::cout << '[' << memory_references << '/' << page_faults << "] at "
                      << std::hex << std::uppercase << virtual_address
                      << " Page " << page_number
                      << std::nouppercase << std::dec << '\n';
        }

        previous_page = page_number;
        have_previous_page = true;

        if (ptrace(static_cast<__ptrace_request>(PTRACE_SINGLESTEP), child, nullptr, nullptr) == -1) {
            perror("PTRACE_SINGLESTEP");
            break;
        }
    }

    double percent = memory_references == 0
                         ? 0.0
                         : 100.0 * static_cast<double>(page_faults) / memory_references;
    std::cout << "Page Allocation: " << max_pages
              << ", RefCount: " << memory_references
              << ", Page Faults: " << page_faults
              << " (" << std::fixed << std::setprecision(4) << percent << "%)\n";

    delete policy;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 0;
}
