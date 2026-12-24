#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <elf.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "offsets.h"

#define MAX_JOBS 512
#define MAX_CTX  8

struct Ctx {
    uint64_t job;
    uint64_t sc;
};

static volatile sig_atomic_t quit = 0;

static void on_sig(int sig) {
    (void)sig;
    quit = 1;
}

static int readMem(pid_t pid, uint64_t addr, void *buf, size_t len) {
    struct iovec loc = { .iov_base = buf, .iov_len = len };
    struct iovec rem = { .iov_base = (void *)(uintptr_t)addr, .iov_len = len };
    return process_vm_readv(pid, &loc, 1, &rem, 1, 0) == (ssize_t)len;
}

static int ptrLooksReal(uint64_t p) {
    return p >= 0x10000ULL && p < 0x0000800000000000ULL && (p & 7ULL) == 0;
}

/*
 * grab libroblox base at offset 0.
 * normal launchers map it by name, sober shoves it in an unnamed /memfd: (deleted)
 * for whatever reason so we fall back to finding a big ~100MB+ r-xp ELF next to com.roblox.client.
 */
static uint64_t findRbxBase(pid_t pid) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/maps", (int)pid);
    FILE *f = fopen(path, "r");
    if (!f)
        return 0;

    char line[1024];
    uint64_t named = 0;
    uint64_t memfd = 0;
    int has_rbx = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "com.roblox.client") || strstr(line, "sober/packages"))
            has_rbx = 1;
        unsigned long long lo = 0, hi = 0, off = 0;
        char perms[8] = {0};
        if (sscanf(line, "%llx-%llx %7s %llx", &lo, &hi, perms, &off) != 4)
            continue;
        if (strstr(line, "libroblox.so")) {
            if (off == 0) {
                named = (uint64_t)lo;
                break;
            }
            if (!named)
                named = (uint64_t)lo - (uint64_t)off;
            continue;
        }
        if (!memfd && perms[0] == 'r' && perms[2] == 'x' && off == 0 && hi > lo &&
            strstr(line, "/memfd:")) {
            uint64_t sz = (uint64_t)(hi - lo);
            if (sz >= (80ULL * 1024 * 1024) && sz <= (320ULL * 1024 * 1024)) {
                unsigned char hdr[4];
                if (readMem(pid, (uint64_t)lo, hdr, 4) &&
                    hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F')
                    memfd = (uint64_t)lo;
            }
        }
    }
    fclose(f);
    if (named)
        return named;
    return has_rbx ? memfd : 0;
}

static int readBuildId(pid_t pid, uint64_t base, char out[41]) {
    out[0] = '\0';
    Elf64_Ehdr eh;
    if (!readMem(pid, base, &eh, sizeof(eh)))
        return 0;
    if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 || eh.e_phnum > 64 || eh.e_phentsize != sizeof(Elf64_Phdr))
        return 0;

    Elf64_Phdr phs[64];
    if (!readMem(pid, base + eh.e_phoff, phs, eh.e_phnum * sizeof(Elf64_Phdr)))
        return 0;

    for (uint16_t i = 0; i < eh.e_phnum; i++) {
        if (phs[i].p_type != PT_NOTE || phs[i].p_memsz == 0 || phs[i].p_memsz > 4096)
            continue;
        uint8_t note[4096];
        size_t sz = (size_t)phs[i].p_memsz;
        if (!readMem(pid, base + phs[i].p_vaddr, note, sz))
            continue;
        size_t pos = 0;
        while (pos + sizeof(Elf64_Nhdr) <= sz) {
            Elf64_Nhdr nh;
            memcpy(&nh, note + pos, sizeof(nh));
            pos += sizeof(nh);
            size_t nsz = (nh.n_namesz + 3u) & ~3u;
            size_t dsz = (nh.n_descsz + 3u) & ~3u;
            if (pos + nsz + dsz > sz)
                break;
            if (nh.n_type == NT_GNU_BUILD_ID && nh.n_namesz == 4 &&
                memcmp(note + pos, "GNU", 3) == 0 && nh.n_descsz == 20) {
                static const char hex[] = "0123456789abcdef";
                const uint8_t *id = note + pos + nsz;
                for (int b = 0; b < 20; b++) {
                    out[b * 2]     = hex[id[b] >> 4];
                    out[b * 2 + 1] = hex[id[b] & 0xf];
                }
                out[40] = '\0';
                return 1;
            }
            pos += nsz + dsz;
        }
    }
    return 0;
}

static const struct Offsets *pickOffsets(const char *buildId) {
    if (buildId && buildId[0]) {
        for (size_t i = 0; i < KNOWN_BUILD_COUNT; i++) {
            if (!strcmp(KNOWN_BUILDS[i].buildId, buildId))
                return &KNOWN_BUILDS[i];
        }
    }
    return NULL;
}

static int commHas(pid_t pid, const char *sub) {
    if (!sub || !*sub)
        return 1;
    char path[64], buf[256];
    snprintf(path, sizeof(path), "/proc/%d/comm", (int)pid);
    FILE *f = fopen(path, "r");
    if (!f)
        return 0;
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = '\0';
    return strstr(buf, sub) != NULL;
}

static pid_t huntPid(const char *filter, uint64_t *baseOut) {
    DIR *d = opendir("/proc");
    if (!d)
        return -1;
    struct dirent *ent;
    pid_t me = getpid();
    while ((ent = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)ent->d_name[0]))
            continue;
        pid_t pid = (pid_t)atoi(ent->d_name);
        if (pid <= 1 || pid == me)
            continue;
        if (!commHas(pid, filter))
            continue;
        uint64_t base = findRbxBase(pid);
        if (base) {
            closedir(d);
            *baseOut = base;
            return pid;
        }
    }
    closedir(d);
    return -1;
}

/* roblox scrambles the lua_State* pair by adding the slot addr's low 32 bits. pointless tbh */
static uint64_t decodeState(pid_t pid, uint64_t slot) {
    uint32_t raw[2];
    if (!readMem(pid, slot, raw, sizeof(raw)))
        return 0;
    uint32_t k = (uint32_t)slot;
    uint64_t ptr = (uint64_t)(uint32_t)(raw[0] - k) | ((uint64_t)(uint32_t)(raw[1] - k) << 32);
    return ptrLooksReal(ptr) ? ptr : 0;
}

static int pullBits(pid_t pid, const struct Offsets *o, uint64_t L, uint32_t *rawOut) {
    if (!L)
        return -1;
    uint64_t g = 0;
    if (!readMem(pid, L + o->stateGlobal, &g, sizeof(g)) || !ptrLooksReal(g))
        return -1;
    uint32_t flags = 0;
    if (!readMem(pid, g + o->regFree, &flags, sizeof(flags)))
        return -1;
    if (rawOut)
        *rawOut = flags;
    return (int)((flags >> 28) & 0x7u);
}

static int validSc(pid_t pid, const struct Offsets *o, uint64_t sc) {
    if (!ptrLooksReal(sc))
        return 0;
    uint64_t l0 = decodeState(pid, sc + o->state0);
    uint64_t l1 = decodeState(pid, sc + o->state0 + o->stateStride);
    if (!l0 && !l1)
        return 0;
    return pullBits(pid, o, l0, NULL) >= 0 || pullBits(pid, o, l1, NULL) >= 0;
}

/* walk TaskScheduler's jobs list instead of scanning the whole heap */
static int getDaContexts(pid_t pid, uint64_t base, const struct Offsets *o,
                         struct Ctx *out, int maxOut) {
    uint64_t ts = 0;
    if (!readMem(pid, base + o->taskSched, &ts, sizeof(ts)) || !ptrLooksReal(ts))
        return 0;

    uint64_t beg = 0, end = 0;
    if (!readMem(pid, ts + o->jobsBegin, &beg, sizeof(beg)) ||
        !readMem(pid, ts + o->jobsEnd, &end, sizeof(end)))
        return 0;
    if (!ptrLooksReal(beg) || end <= beg)
        return 0;

    size_t cnt = (size_t)((end - beg) / 16ULL);
    if (!cnt)
        return 0;
    if (cnt > MAX_JOBS)
        cnt = MAX_JOBS;

    uint64_t pairs[MAX_JOBS * 2];
    if (!readMem(pid, beg, pairs, cnt * 16))
        return 0;

    int found = 0;
    for (size_t i = 0; i < cnt && found < maxOut; i++) {
        uint64_t job = pairs[i * 2];
        if (!ptrLooksReal(job))
            continue;
        uint64_t sc = 0;
        if (!readMem(pid, job + o->jobCtx, &sc, sizeof(sc)) || !validSc(pid, o, sc))
            continue;
        int dup = 0;
        for (int j = 0; j < found; j++) {
            if (out[j].sc == sc) {
                dup = 1;
                break;
            }
        }
        if (!dup) {
            out[found].job = job;
            out[found].sc  = sc;
            found++;
        }
    }
    return found;
}

static void now_str(char *buf, size_t n) {
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    strftime(buf, n, "%H:%M:%S", &tm);
}

static int useColor(void) {
    return isatty(STDOUT_FILENO) && getenv("NO_COLOR") == NULL;
}

static const char *fmtBit(int bits, int idx, int color) {
    if (bits < 0)
        return color ? "\033[90m--\033[0m     " : "--     ";
    if (bits & (1 << idx))
        return color ? "\033[32mOK\033[0m     " : "OK     ";
    return color ? "\033[31;1mTRIPPED\033[0m" : "TRIPPED";
}

static int isApexAround(pid_t target) {
    char path[64], comm[64];
    struct stat tst, st;
    snprintf(path, sizeof(path), "/proc/%d", (int)target);
    if (stat(path, &tst) != 0)
        return 0;
    DIR *d = opendir("/proc");
    if (!d)
        return 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)ent->d_name[0]))
            continue;
        int p = atoi(ent->d_name);
        if (p <= 1)
            continue;
        snprintf(path, sizeof(path), "/proc/%d", p);
        if (stat(path, &st) != 0 || st.st_uid != tst.st_uid)
            continue;
        snprintf(path, sizeof(path), "/proc/%d/comm", p);
        FILE *f = fopen(path, "r");
        if (!f)
            continue;
        size_t n = fread(comm, 1, sizeof(comm) - 1, f);
        fclose(f);
        while (n > 0 && (comm[n - 1] == '\n' || comm[n - 1] == '\r'))
            n--;
        comm[n] = '\0';
        if (!strcasecmp(comm, "apex") || !strcasecmp(comm, "apex-debug")) {
            closedir(d);
            return 1;
        }
    }
    closedir(d);
    return 0;
}

static const char *NewPhoneWhoDis(pid_t pid) {
    char path[64], buf[1024];
    const char *guess = NULL;

    snprintf(path, sizeof(path), "/proc/%d/exe", (int)pid);
    ssize_t elen = readlink(path, buf, sizeof(buf) - 1);
    if (elen > 0) {
        buf[elen] = '\0';
        if (strcasestr(buf, "apex"))
            return "apex";
        if (strcasestr(buf, "sober"))
            return "sober";
        if (strcasestr(buf, "mocktail"))
            guess = "mocktail";
    }

    snprintf(path, sizeof(path), "/proc/%d/maps", (int)pid);
    FILE *f = fopen(path, "r");
    if (f) {
        while (fgets(buf, sizeof(buf), f)) {
            if (strstr(buf, "org.vinegarhq.Sober") || strstr(buf, "sober/packages") || strstr(buf, "memfd:sober")) {
                fclose(f);
                return "sober";
            }
            if (strcasestr(buf, "/apex") || strcasestr(buf, "apex-worker") || strcasestr(buf, "apex-debug")) {
                fclose(f);
                return "apex";
            }
            if (strcasestr(buf, "mocktail"))
                guess = "mocktail";
        }
        fclose(f);
    }

    if (!guess) {
        snprintf(path, sizeof(path), "/proc/%d/cmdline", (int)pid);
        f = fopen(path, "r");
        if (f) {
            size_t n = fread(buf, 1, sizeof(buf) - 1, f);
            fclose(f);
            for (size_t i = 0; i < n; i++)
                if (buf[i] == '\0') buf[i] = ' ';
            buf[n] = '\0';
            if (strcasestr(buf, "apex"))
                return "apex";
            if (strcasestr(buf, "sober"))
                return "sober";
            if (strcasestr(buf, "mocktail"))
                guess = "mocktail";
        }
    }

    if (guess && !strcmp(guess, "mocktail") && isApexAround(pid))
        return "apex";
    return guess ? guess : "unknown";
}

static void dump_status(const char *launcher, pid_t pid, const struct Offsets *o, uint64_t sc,
                         int combined, int locB, uint32_t locRaw,
                         int coreB, uint32_t coreRaw, int changed, int color) {
    char ts[16];
    now_str(ts, sizeof(ts));

    const char *c_ok   = color ? "\033[32;1m" : "";
    const char *c_bad  = color ? "\033[31;1m" : "";
    const char *c_dim  = color ? "\033[90m"   : "";
    const char *c_bold = color ? "\033[1m"    : "";
    const char *c_rst  = color ? "\033[0m"    : "";

    static const char *names[3] = {
        "capture  (b28)",
        "tstring  (b29)",
        "bytecode (b30)",
    };

    printf("\n%sluau-vreader%s  %s|%s  %s%s%s  %s|%s  pid %d  %s|%s  build %s  %s|%s  sc 0x%llx  %s[%s]%s%s\n",
           c_bold, c_rst, c_dim, c_rst, c_bold, launcher, c_rst, c_dim, c_rst, (int)pid, c_dim, c_rst, o->ver,
           c_dim, c_rst, (unsigned long long)sc, c_dim, ts, c_rst,
           changed ? (color ? "  \033[33;1m<-- CHANGED\033[0m" : "  <-- CHANGED") : "");
    printf("%s------------------------------------------------------------------------%s\n", c_dim, c_rst);
    printf("  overall         : 0x%x  %s[%s]%s%s\n",
           combined,
           combined == 0x7 ? c_ok : c_bad,
           combined == 0x7 ? "CLEAN" : "VIOLATED",
           c_rst,
           combined == 0x7 ? (color ? "  \033[32;1mBro YOU'RE CLEAN AF\033[0m" : "  Bro YOU'RE CLEAN AF") : "");
    for (int b = 0; b < 3; b++) {
        printf("  %s  : %s   %s(local:%s  core:%s)%s\n",
               names[b],
               fmtBit(combined, b, color),
               c_dim,
               fmtBit(locB, b, color),
               fmtBit(coreB, b, color),
               c_rst);
    }
    printf("  %sraw             : local=0x%08x  core=0x%08x%s\n",
           c_dim, locRaw, coreRaw, c_rst);
    fflush(stdout);
}

static void usage(const char *argv0) {
    fprintf(stderr,
        "usage: %s [options] [-- CMD [ARGS...]]\n"
        "  -p, --pid PID          read a specific pid (no ptrace, just process_vm_readv)\n"
        "  -n, --proc NAME        filter /proc/<pid>/comm by substring\n"
        "  -i, --interval MS      poll interval in ms (default 250)\n"
        "  -1, --once             read once and exit\n"
        "  --ts HEX               override TaskScheduler singleton rva\n"
        "  --jobs-begin HEX       override TaskScheduler->jobs begin offset\n"
        "  --jobs-end HEX         override TaskScheduler->jobs end offset\n"
        "  --job-ctx HEX          override job->ScriptContext offset\n"
        "  --state0 HEX           override ScriptContext->local lua_State slot offset\n"
        "  --stride HEX           override local->core slot stride\n"
        "  --global HEX           override lua_State->global_State offset\n"
        "  --flags HEX            override global_State->registry_free offset\n"
        "  -- CMD [ARGS...]       spawn launcher as a child (skips sudo under yama=1)\n",
        argv0);
}

static uint64_t parse_hex(const char *s) {
    char *end = NULL;
    unsigned long long v = strtoull(s, &end, 0);
    if (!s || !*s || (end && *end)) {
        fprintf(stderr, "bad number: %s\n", s ? s : "(null)");
        exit(2);
    }
    return (uint64_t)v;
}

int main(int argc, char **argv) {
    struct Offsets o = KNOWN_BUILDS[0];
    struct Offsets cliO = {0};
    int cliMask = 0;
    pid_t pid = -1;
    const char *procFilter = NULL;
    int interval = 250;
    int once = 0;
    char **childArgv = NULL;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--")) {
            if (i + 1 < argc)
                childArgv = &argv[i + 1];
            break;
        }
        if ((!strcmp(argv[i], "-p") || !strcmp(argv[i], "--pid")) && i + 1 < argc)
            pid = (pid_t)atoi(argv[++i]);
        else if ((!strcmp(argv[i], "-n") || !strcmp(argv[i], "--proc")) && i + 1 < argc)
            procFilter = argv[++i];
        else if ((!strcmp(argv[i], "-i") || !strcmp(argv[i], "--interval")) && i + 1 < argc)
            interval = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-1") || !strcmp(argv[i], "--once"))
            once = 1;
        else if (!strcmp(argv[i], "--ts") && i + 1 < argc) {
            cliO.taskSched = parse_hex(argv[++i]); cliMask |= 1;
        } else if (!strcmp(argv[i], "--jobs-begin") && i + 1 < argc) {
            cliO.jobsBegin = parse_hex(argv[++i]); cliMask |= 2;
        } else if (!strcmp(argv[i], "--jobs-end") && i + 1 < argc) {
            cliO.jobsEnd = parse_hex(argv[++i]); cliMask |= 4;
        } else if (!strcmp(argv[i], "--job-ctx") && i + 1 < argc) {
            cliO.jobCtx = parse_hex(argv[++i]); cliMask |= 8;
        } else if (!strcmp(argv[i], "--state0") && i + 1 < argc) {
            cliO.state0 = parse_hex(argv[++i]); cliMask |= 16;
        } else if (!strcmp(argv[i], "--stride") && i + 1 < argc) {
            cliO.stateStride = parse_hex(argv[++i]); cliMask |= 32;
        } else if (!strcmp(argv[i], "--global") && i + 1 < argc) {
            cliO.stateGlobal = parse_hex(argv[++i]); cliMask |= 64;
        } else if (!strcmp(argv[i], "--flags") && i + 1 < argc) {
            cliO.regFree = parse_hex(argv[++i]); cliMask |= 128;
        } else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) {
            usage(argv[0]);
            return 0;
        } else {
            usage(argv[0]);
            return 2;
        }
    }
    if (interval < 20)
        interval = 20;

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);

    fprintf(stderr, "warning: test on throwaway accounts only — this tool does not hide itself or protect your account.\n");

    pid_t childPid = -1;
    if (childArgv) {
        childPid = fork();
        if (childPid < 0) {
            perror("fork");
            return 1;
        }
        if (childPid == 0) {
            execvp(childArgv[0], childArgv);
            perror("execvp");
            _exit(127);
        }
    }

    uint64_t base = 0;
    if (pid > 0) {
        base = findRbxBase(pid);
        if (!base) {
            fprintf(stderr, "pid %d doesnt have libroblox.so mapped (or permission denied, try sudo)\n", (int)pid);
            return 1;
        }
    } else {
        printf("waiting for a process with libroblox.so...\n");
        while (!quit) {
            if (childPid > 0 && waitpid(childPid, NULL, WNOHANG) == childPid) {
                fprintf(stderr, "child exited before libroblox.so loaded\n");
                return 1;
            }
            pid = huntPid(procFilter, &base);
            if (pid > 0 && base)
                break;
            if (once && childPid < 0) {
                fprintf(stderr, "no libroblox.so process found (try sudo if sandboxed)\n");
                return 1;
            }
            usleep(250 * 1000);
        }
        if (quit)
            return 0;
    }

    char buildId[41];
    if (readBuildId(pid, base, buildId)) {
        const struct Offsets *matched = pickOffsets(buildId);
        if (matched) {
            o = *matched;
        } else {
            fprintf(stderr, "note: unknown libroblox build id %s (falling back to %s; pass --ts if needed)\n",
                    buildId, o.ver);
        }
    }
    if (cliMask & 1)   o.taskSched   = cliO.taskSched;
    if (cliMask & 2)   o.jobsBegin   = cliO.jobsBegin;
    if (cliMask & 4)   o.jobsEnd     = cliO.jobsEnd;
    if (cliMask & 8)   o.jobCtx      = cliO.jobCtx;
    if (cliMask & 16)  o.state0      = cliO.state0;
    if (cliMask & 32)  o.stateStride = cliO.stateStride;
    if (cliMask & 64)  o.stateGlobal = cliO.stateGlobal;
    if (cliMask & 128) o.regFree     = cliO.regFree;

    const char *launcher = NewPhoneWhoDis(pid);
    printf("target launcher=%s  pid=%d  libroblox=0x%llx  build=%s (ts=0x%llx)\n",
           launcher, (int)pid, (unsigned long long)base, o.ver, (unsigned long long)o.taskSched);
    fflush(stdout);

    struct Ctx ctxs[MAX_CTX];
    int nctx = 0;
    int lastSig = -1;
    int ticks = 0;

    while (!quit) {
        if (nctx == 0 || (ticks % 10) == 0) {
            int n = getDaContexts(pid, base, &o, ctxs, MAX_CTX);
            if (n > 0)
                nctx = n;
        }

        if (nctx == 0) {
            if (childPid > 0 && waitpid(childPid, NULL, WNOHANG) == childPid) {
                fprintf(stderr, "child exited before ScriptContext appeared\n");
                return 1;
            }
            if (once && childPid < 0) {
                printf("no active ScriptContext yet (join a game first)\n");
                return 1;
            }
            if ((ticks % 8) == 0) {
                char ts[16];
                now_str(ts, sizeof(ts));
                printf("[%s] waiting for game ScriptContext...\n", ts);
                fflush(stdout);
            }
            ticks++;
            usleep((useconds_t)interval * 1000);
            continue;
        }

        int picked = -1;
        int locB = -1, coreB = -1;
        uint32_t locRaw = 0, coreRaw = 0;
        for (int i = nctx - 1; i >= 0; i--) {
            uint64_t l0 = decodeState(pid, ctxs[i].sc + o.state0);
            uint64_t l1 = decodeState(pid, ctxs[i].sc + o.state0 + o.stateStride);
            int b0 = pullBits(pid, &o, l0, &locRaw);
            int b1 = pullBits(pid, &o, l1, &coreRaw);
            if (b0 >= 0 || b1 >= 0) {
                picked = i;
                locB = b0;
                coreB = b1;
                break;
            }
        }

        if (picked < 0) {
            if (errno == ESRCH) {
                printf("target pid %d exited.\n", (int)pid);
                break;
            }
            nctx = 0;
            lastSig = -1;
            continue;
        }

        int combined = (locB >= 0 ? locB : 0x7) & (coreB >= 0 ? coreB : 0x7);
        int sig = (combined << 8) | ((locB & 0xf) << 4) | (coreB & 0xf);
        if (sig != lastSig || once || (ticks % 20) == 0) {
            dump_status(launcher, pid, &o, ctxs[picked].sc, combined,
                         locB, locRaw, coreB, coreRaw,
                         lastSig >= 0 && sig != lastSig,
                         useColor());
            lastSig = sig;
        }

        if (once) {
            if (childPid > 0)
                waitpid(childPid, NULL, 0);
            return (combined == 0x7) ? 0 : 3;
        }

        ticks++;
        usleep((useconds_t)interval * 1000);
    }

    if (childPid > 0)
        waitpid(childPid, NULL, 0);
    return 0;
}
