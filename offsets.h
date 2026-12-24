#ifndef OFFSETS_H
#define OFFSETS_H

#include <stddef.h>
#include <stdint.h>

/*
 * add a new entry here when roblox updates (matched automatically by ELF build id).
 * taskSched is relative to libroblox.so base (file offset 0).
 */
struct Offsets {
    const char *ver;
    const char *buildId;     /* 40-char lowercase hex GNU build id */
    uint64_t taskSched;
    uint64_t jobsBegin;
    uint64_t jobsEnd;
    uint64_t jobCtx;
    uint64_t state0;
    uint64_t stateStride;
    uint64_t stateGlobal;
    uint64_t regFree;
};

static const struct Offsets KNOWN_BUILDS[] = {
    {
        .ver         = "2.750.2046",
        .buildId     = "13370089d386084707905b264a71676e09fdd532",
        .taskSched   = 0x07ABF738ULL,
        .jobsBegin   = 0xD0ULL,
        .jobsEnd     = 0xD8ULL,
        .jobCtx      = 0x1B0ULL,
        .state0      = 0x470ULL,
        .stateStride = 0x320ULL,
        .stateGlobal = 0x18ULL,
        .regFree     = 0x630ULL,
    },
    {
        .ver         = "2.749.1427",
        .buildId     = "b058394e9f1c8a45e8f7a212beed941c1bf69554",
        .taskSched   = 0x0783C8B8ULL,
        .jobsBegin   = 0xD0ULL,
        .jobsEnd     = 0xD8ULL,
        .jobCtx      = 0x1B0ULL,
        .state0      = 0x470ULL,
        .stateStride = 0x2F8ULL,
        .stateGlobal = 0x48ULL,
        .regFree     = 0x628ULL,
    },
    {
        .ver         = "2.748.1527",
        .buildId     = "00ce2627eafafafe6257fdf5a544879fa2da7424",
        .taskSched   = 0x077380F8ULL,
        .jobsBegin   = 0xD0ULL,
        .jobsEnd     = 0xD8ULL,
        .jobCtx      = 0x1B0ULL,
        .state0      = 0x3F8ULL,
        .stateStride = 0x2F0ULL,
        .stateGlobal = 0x68ULL,
        .regFree     = 0x628ULL,
    },
};

#define KNOWN_BUILD_COUNT (sizeof(KNOWN_BUILDS) / sizeof(KNOWN_BUILDS[0]))

#endif
