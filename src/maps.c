#define _POSIX_C_SOURCE 200809L
#include "utrace.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int maps_parse_line(const char *line, mem_region_t *out) {
    if (!line || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    unsigned long start = 0, end = 0, offset = 0;
    unsigned int dev_maj = 0, dev_min = 0;
    unsigned long inode = 0;
    char perms[8] = {0};
    int consumed = 0;

    int matched = sscanf(line, "%lx-%lx %4s %lx %x:%x %lu %n",
                         &start, &end, perms, &offset,
                         &dev_maj, &dev_min, &inode, &consumed);
    if (matched < 6) {
        return -1;
    }

    out->start = (uint64_t)start;
    out->end = (uint64_t)end;
    memcpy(out->perms, perms, 4);
    out->perms[4] = '\0';
    out->offset = (uint64_t)offset;

    if (consumed > 0 && line[consumed] != '\0') {
        const char *p = line + consumed;
        while (*p == ' ' || *p == '\t') {
            p++;
        }
        size_t len = strcspn(p, "\r\n");
        if (len >= UTRACE_PATH_MAX) {
            len = UTRACE_PATH_MAX - 1;
        }
        memcpy(out->pathname, p, len);
        out->pathname[len] = '\0';
    } else {
        snprintf(out->pathname, UTRACE_PATH_MAX, "[anon]");
    }

    if (out->pathname[0] == '\0') {
        snprintf(out->pathname, UTRACE_PATH_MAX, "[anon]");
    }
    return 0;
}

int maps_load(pid_t pid, proc_maps_t *maps) {
    if (!maps) {
        return -1;
    }
    maps->count = 0;

    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/maps", (int)pid);
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return -1;
    }

    char line[512];
    while (fgets(line, sizeof(line), fp) && maps->count < UTRACE_MAX_MAPS) {
        if (maps_parse_line(line, &maps->regions[maps->count]) == 0) {
            maps->count++;
        }
    }

    fclose(fp);
    return 0;
}

const mem_region_t *maps_find(const proc_maps_t *maps, uint64_t addr) {
    if (!maps) {
        return NULL;
    }
    for (size_t i = 0; i < maps->count; i++) {
        if (addr >= maps->regions[i].start && addr < maps->regions[i].end) {
            return &maps->regions[i];
        }
    }
    return NULL;
}
