#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "../include/collector.h"
#include "../include/sha256.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <time.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/uio.h>
#include <sys/resource.h>
#include <dirent.h>

#define MAX_LINE 2048

static int64_t get_time_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static void escape_json_string(const char *in, char *out, size_t max_out) {
    size_t i = 0, j = 0;
    while (in && in[i] && j + 2 < max_out) {
        if (in[i] == '\\' || in[i] == '"') {
            out[j++] = '\\';
            out[j++] = in[i++];
        } else if (in[i] == '\n') {
            out[j++] = '\\';
            out[j++] = 'n';
            i++;
        } else if (in[i] == '\t') {
            out[j++] = '\\';
            out[j++] = 't';
            i++;
        } else {
            out[j++] = in[i++];
        }
    }
    out[j] = '\0';
}

static int secure_open_temp_file(int dir_fd, const char *dir, const char *prefix, char *out_path, size_t out_path_size, char *out_bname, size_t out_bname_size) {
    for (int attempt = 0; attempt < 64; attempt++) {
        uint64_t ns = get_time_ns();
        int r = rand();
        char bname[256];
        if (snprintf(bname, sizeof(bname), "%s.tmp.%d_%llu_%x", prefix, (int)getpid(), (unsigned long long)ns, r) >= (int)sizeof(bname)) {
            return -1;
        }
        if (snprintf(out_path, out_path_size, "%s/%s", dir, bname) >= (int)out_path_size) {
            return -1;
        }
        if (out_bname && out_bname_size > 0) {
            snprintf(out_bname, out_bname_size, "%s", bname);
        }
        int flags = O_WRONLY | O_CREAT | O_EXCL;
#ifdef O_NOFOLLOW
        flags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
        flags |= O_CLOEXEC;
#endif
        int fd = -1;
        if (dir_fd >= 0) {
            fd = openat(dir_fd, bname, flags, 0644);
        } else {
            fd = open(out_path, flags, 0644);
        }
        if (fd >= 0) {
            return fd;
        }
        if (errno != EEXIST) {
            return -1;
        }
    }
    return -1;
}

volatile sig_atomic_t g_collector_interrupted = 0;

static void collector_signal_handler(int sig) {
    (void)sig;
    g_collector_interrupted = 1;
}

void collector_install_signal_handlers(void) {
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = collector_signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* No SA_RESTART so blocked I/O returns EINTR */
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
}

void collector_init_config(collector_config_t *cfg) {
    if (!cfg) return;
    memset(cfg, 0, sizeof(*cfg));
    cfg->pid = 0;
    cfg->max_total_bytes = 64 * 1024 * 1024;   /* 64 MB */
    cfg->max_region_bytes = 32 * 1024 * 1024;  /* 32 MB */
    cfg->policy = POLICY_ALL_READABLE;
    cfg->backend = BACKEND_AUTO;
    cfg->verbose = 0;
    cfg->timeout_ms = 0;                       /* 0 = unlimited */
    cfg->json_output = 0;
    cfg->key_file[0] = '\0';
    cfg->key_fd = -1;
}

int collector_get_exe_path(pid_t pid, char *buf, size_t buf_size) {
    char link_path[128];
    snprintf(link_path, sizeof(link_path), "/proc/%d/exe", (int)pid);
    ssize_t len = readlink(link_path, buf, buf_size - 1);
    if (len > 0) {
        buf[len] = '\0';
        return 0;
    }
    buf[0] = '\0';
    return -1;
}

int collector_get_process_starttime(pid_t pid, uint64_t *starttime_out) {
    if (pid <= 0 || !starttime_out) return -1;
    char stat_path[128];
    snprintf(stat_path, sizeof(stat_path), "/proc/%d/stat", (int)pid);
    FILE *fp = fopen(stat_path, "r");
    if (!fp) {
        return -1;
    }
    char line[4096];
    if (!fgets(line, sizeof(line), fp)) {
        fclose(fp);
        return -1;
    }
    fclose(fp);

    char *paren = strrchr(line, ')');
    if (!paren) return -1;

    char *p = paren + 1;
    while (*p == ' ' || *p == '\t') p++;

    for (int field = 3; field < 22; field++) {
        char *space = strchr(p, ' ');
        if (!space) return -1;
        p = space + 1;
        while (*p == ' ' || *p == '\t') p++;
    }

    char *endptr = NULL;
    uint64_t st = strtoull(p, &endptr, 10);
    if (endptr == p) return -1;

    *starttime_out = st;
    return 0;
}

static uint16_t elf_rd16(const unsigned char *p, int is_be) {
    if (is_be) {
        return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
    }
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t elf_rd32(const unsigned char *p, int is_be) {
    if (is_be) {
        return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
               ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
    }
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t elf_rd64(const unsigned char *p, int is_be) {
    if (is_be) {
        return ((uint64_t)elf_rd32(p, 1) << 32) | (uint64_t)elf_rd32(p + 4, 1);
    }
    return (uint64_t)elf_rd32(p, 0) | ((uint64_t)elf_rd32(p + 4, 0) << 32);
}

/* Overflow-safe range check against signed off_t on both 32-bit and 64-bit hosts. */
static int elf_range_fits_off_t(uint64_t off, uint64_t len) {
    uint64_t max_off = (sizeof(off_t) >= 8)
        ? (uint64_t)0x7FFFFFFFFFFFFFFFULL
        : (uint64_t)0x7FFFFFFFULL;
    if (off > max_off || len > max_off || off > max_off - len) {
        return 0;
    }
    return 1;
}

static int elf_parse_header_meta(
    int fd,
    uint64_t *file_size_out,
    int *is_64_out,
    int *is_be_out,
    uint16_t *e_type_out,
    uint64_t *phoff_out,
    uint16_t *phentsize_out,
    uint16_t *phnum_out
) {
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 52) {
        return -1;
    }
    uint64_t file_size = (uint64_t)st.st_size;
    unsigned char ehdr[64];
    size_t to_read = (file_size < sizeof(ehdr)) ? (size_t)file_size : sizeof(ehdr);
    ssize_t n = pread(fd, ehdr, to_read, 0);
    if (n < 52) return -1;
    if (memcmp(ehdr, "\x7f\x45\x4c\x46", 4) != 0) return -1;

    unsigned char ei_class = ehdr[4];
    unsigned char ei_data  = ehdr[5];
    if (ei_class != 1 && ei_class != 2) return -1; /* Only ELFCLASS32 or ELFCLASS64 */
    if (ei_data  != 1 && ei_data  != 2) return -1; /* Only ELFDATA2LSB or ELFDATA2MSB */

    int is_64 = (ei_class == 2);
    int is_be = (ei_data == 2);
    if (is_64 && (n < 64 || file_size < 64)) return -1;

    uint16_t e_type = elf_rd16(ehdr + 16, is_be);
    uint64_t phoff = is_64 ? elf_rd64(ehdr + 32, is_be) : (uint64_t)elf_rd32(ehdr + 28, is_be);
    uint16_t phentsize = is_64 ? elf_rd16(ehdr + 54, is_be) : elf_rd16(ehdr + 42, is_be);
    uint16_t phnum = is_64 ? elf_rd16(ehdr + 56, is_be) : elf_rd16(ehdr + 44, is_be);

    /* PN_XNUM (0xFFFF) extended program-header numbering is unsupported: fail closed explicitly. */
    if (phnum == 0xFFFFu) return -1;

    if (phnum > 0) {
        uint16_t min_phent = is_64 ? 56 : 32;
        if (phoff == 0 || phentsize < min_phent) return -1;
        if (phoff > file_size) return -1;
        /* Overflow-safe table bounds check: phoff + phnum * phentsize <= file_size */
        if ((uint64_t)phnum > (file_size - phoff) / (uint64_t)phentsize) return -1;
        uint64_t table_bytes = (uint64_t)phnum * (uint64_t)phentsize;
        if (!elf_range_fits_off_t(phoff, table_bytes)) return -1;
    }

    *file_size_out = file_size;
    *is_64_out = is_64;
    *is_be_out = is_be;
    *e_type_out = e_type;
    *phoff_out = phoff;
    *phentsize_out = phentsize;
    *phnum_out = phnum;
    return 0;
}

int collector_read_elf_build_id(const char *exe_path, char *build_id_out, size_t max_len) {
    if (!exe_path || !build_id_out || max_len < 2) return -1;
    build_id_out[0] = '\0';

    int fd = open(exe_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;

    uint64_t file_size = 0, phoff = 0;
    int is_64 = 0, is_be = 0;
    uint16_t e_type = 0, phentsize = 0, phnum = 0;
    if (elf_parse_header_meta(fd, &file_size, &is_64, &is_be, &e_type, &phoff, &phentsize, &phnum) != 0) {
        close(fd);
        return -1;
    }

    uint16_t max_scan = (phnum > 1024) ? 1024 : phnum;
    size_t ph_sz = is_64 ? 56 : 32;
    for (uint16_t i = 0; i < max_scan; i++) {
        uint64_t entry_off = phoff + (uint64_t)i * (uint64_t)phentsize;
        if (!elf_range_fits_off_t(entry_off, (uint64_t)ph_sz)) break;
        unsigned char phdr[56];
        if (pread(fd, phdr, ph_sz, (off_t)entry_off) != (ssize_t)ph_sz) break;
        uint32_t p_type = elf_rd32(phdr, is_be);
        if (p_type != 4) continue; /* PT_NOTE */
        uint64_t p_offset = is_64 ? elf_rd64(phdr + 8, is_be) : (uint64_t)elf_rd32(phdr + 4, is_be);
        uint64_t p_filesz = is_64 ? elf_rd64(phdr + 32, is_be) : (uint64_t)elf_rd32(phdr + 16, is_be);
        if (p_filesz == 0 || p_filesz > 65536 || p_offset > file_size || p_filesz > file_size - p_offset) {
            continue;
        }
        if (!elf_range_fits_off_t(p_offset, p_filesz)) continue;
        unsigned char *notes = (unsigned char *)malloc((size_t)p_filesz);
        if (!notes) continue;
        if (pread(fd, notes, (size_t)p_filesz, (off_t)p_offset) == (ssize_t)p_filesz) {
            size_t no = 0;
            while (no + 12 <= (size_t)p_filesz) {
                uint32_t namesz = elf_rd32(notes + no, is_be);
                uint32_t descsz = elf_rd32(notes + no + 4, is_be);
                uint32_t ntype  = elf_rd32(notes + no + 8, is_be);
                no += 12;
                if (namesz > (size_t)p_filesz || descsz > (size_t)p_filesz) break;
                size_t pnamesz = ((size_t)namesz + 3u) & ~3u;
                size_t pdescsz = ((size_t)descsz + 3u) & ~3u;
                if (pnamesz > (size_t)p_filesz - no || (size_t)descsz > (size_t)p_filesz - no - pnamesz) break;
                if (ntype == 3 && namesz >= 3 && memcmp(notes + no, "GNU", 3) == 0) {
                    const unsigned char *desc = notes + no + pnamesz;
                    if (descsz > 0 && (size_t)descsz * 2u + 1u <= max_len) {
                        for (uint32_t b = 0; b < descsz; b++) {
                            sprintf(&build_id_out[b * 2], "%02x", desc[b]);
                        }
                        build_id_out[descsz * 2] = '\0';
                        free(notes);
                        close(fd);
                        return 0;
                    }
                }
                if (pdescsz > (size_t)p_filesz - no - pnamesz) break;
                no += pnamesz + pdescsz;
            }
        }
        free(notes);
    }

    close(fd);
    return -1;
}

static void put_json_escaped(FILE *out, const char *buf, size_t n);

typedef struct {
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint32_t p_flags;
    uint64_t p_align;
} elf_pt_load_t;

void collector_emit_elf_identity_json(FILE *out, const char *exe_path) {
    if (!out || !exe_path || !exe_path[0]) return;
    int fd = open(exe_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        fputs(",\"elf_identity_status\":\"UNAVAILABLE\"", out);
        return;
    }

    uint64_t file_size = 0, phoff = 0;
    int is_64 = 0, is_be = 0;
    uint16_t e_type = 0, phentsize = 0, phnum = 0;
    if (elf_parse_header_meta(fd, &file_size, &is_64, &is_be, &e_type, &phoff, &phentsize, &phnum) != 0) {
        close(fd);
        fputs(",\"elf_identity_status\":\"INVALID_ELF\"", out);
        return;
    }

    /* Parse and validate all scanned PT_LOAD entries BEFORE emitting any JSON. */
    enum { MAX_PT_LOADS = 32, MAX_PH_SCAN = 1024 };
    elf_pt_load_t loads[MAX_PT_LOADS];
    size_t emitted = 0;
    size_t scanned_loads = 0;
    int phdrs_truncated = (phnum > MAX_PH_SCAN);
    uint16_t scan_limit = phdrs_truncated ? MAX_PH_SCAN : phnum;
    size_t ph_sz = is_64 ? 56 : 32;

    for (uint16_t i = 0; i < scan_limit; i++) {
        uint64_t entry_off = phoff + (uint64_t)i * (uint64_t)phentsize;
        if (!elf_range_fits_off_t(entry_off, (uint64_t)ph_sz)) {
            close(fd);
            fputs(",\"elf_identity_status\":\"INVALID_ELF\"", out);
            return;
        }
        unsigned char ph[56];
        if (pread(fd, ph, ph_sz, (off_t)entry_off) != (ssize_t)ph_sz) {
            close(fd);
            fputs(",\"elf_identity_status\":\"INVALID_ELF\"", out);
            return; /* Truncated or unreadable program header: fail closed with no partial JSON */
        }
        uint32_t p_type = elf_rd32(ph, is_be);
        if (p_type != 1) continue; /* PT_LOAD */

        elf_pt_load_t seg;
        if (is_64) {
            seg.p_flags  = elf_rd32(ph + 4, is_be);
            seg.p_offset = elf_rd64(ph + 8, is_be);
            seg.p_vaddr  = elf_rd64(ph + 16, is_be);
            seg.p_paddr  = elf_rd64(ph + 24, is_be);
            seg.p_filesz = elf_rd64(ph + 32, is_be);
            seg.p_memsz  = elf_rd64(ph + 40, is_be);
            seg.p_align  = elf_rd64(ph + 48, is_be);
        } else {
            seg.p_offset = (uint64_t)elf_rd32(ph + 4, is_be);
            seg.p_vaddr  = (uint64_t)elf_rd32(ph + 8, is_be);
            seg.p_paddr  = (uint64_t)elf_rd32(ph + 12, is_be);
            seg.p_filesz = (uint64_t)elf_rd32(ph + 16, is_be);
            seg.p_memsz  = (uint64_t)elf_rd32(ph + 20, is_be);
            seg.p_flags  = elf_rd32(ph + 24, is_be);
            seg.p_align  = (uint64_t)elf_rd32(ph + 28, is_be);
        }

        /* Strict PT_LOAD structural invariants (System V ELF ABI):
         * 1. p_filesz <= p_memsz
         * 2. p_offset + p_filesz <= file_size (overflow-safe)
         * 3. p_vaddr + p_memsz must not wrap ELF32 (0xFFFFFFFF) or ELF64 (UINT64_MAX) address space
         * 4. If p_align > 1: p_align must be a power of 2 and (p_offset % p_align) == (p_vaddr % p_align)
         */
        if (seg.p_filesz > seg.p_memsz) {
            close(fd);
            fputs(",\"elf_identity_status\":\"INVALID_ELF\"", out);
            return;
        }
        if (seg.p_filesz > 0 && (seg.p_offset > file_size || seg.p_filesz > file_size - seg.p_offset)) {
            close(fd);
            fputs(",\"elf_identity_status\":\"INVALID_ELF\"", out);
            return;
        }
        {
            uint64_t max_vaddr = is_64 ? UINT64_MAX : (uint64_t)0xFFFFFFFFULL;
            if (seg.p_vaddr > max_vaddr || seg.p_memsz > max_vaddr || seg.p_vaddr > max_vaddr - seg.p_memsz) {
                close(fd);
                fputs(",\"elf_identity_status\":\"INVALID_ELF\"", out);
                return;
            }
        }
        if (seg.p_align > 1) {
            if ((seg.p_align & (seg.p_align - 1u)) != 0) {
                close(fd);
                fputs(",\"elf_identity_status\":\"INVALID_ELF\"", out);
                return;
            }
            if (((seg.p_offset ^ seg.p_vaddr) & (seg.p_align - 1u)) != 0) {
                close(fd);
                fputs(",\"elf_identity_status\":\"INVALID_ELF\"", out);
                return;
            }
        }

        scanned_loads++;
        if (emitted < MAX_PT_LOADS) {
            loads[emitted++] = seg;
        }
    }
    close(fd);

    char elf_bid[128];
    if (collector_read_elf_build_id(exe_path, elf_bid, sizeof(elf_bid)) == 0 && elf_bid[0] != '\0') {
        fputs(",\"build_id\":\"", out);
        put_json_escaped(out, elf_bid, strlen(elf_bid));
        fputc('"', out);
    }

    int pt_loads_truncated = phdrs_truncated || (scanned_loads > MAX_PT_LOADS);
    const char *et_str = (e_type == 2) ? "ET_EXEC" : (e_type == 3) ? "ET_DYN" : "unknown";
    fprintf(out, ",\"elf_identity_status\":\"OK\",\"elf_type\":\"%s\",\"phdrs_truncated\":%s,\"pt_loads_truncated\":%s,\"pt_loads_scanned\":%zu",
            et_str,
            phdrs_truncated ? "true" : "false",
            pt_loads_truncated ? "true" : "false",
            scanned_loads);
    if (phdrs_truncated) {
        fputs(",\"pt_loads_total\":null", out);
    } else {
        fprintf(out, ",\"pt_loads_total\":%zu", scanned_loads);
    }
    fputs(",\"pt_loads\":[", out);
    for (size_t i = 0; i < emitted; i++) {
        fprintf(out, "%s{\"p_type\":1,\"p_offset\":%llu,\"p_vaddr\":%llu,\"p_paddr\":%llu,\"p_filesz\":%llu,\"p_memsz\":%llu,\"p_flags\":%u,\"p_align\":%llu}",
                (i == 0) ? "" : ",",
                (unsigned long long)loads[i].p_offset,
                (unsigned long long)loads[i].p_vaddr,
                (unsigned long long)loads[i].p_paddr,
                (unsigned long long)loads[i].p_filesz,
                (unsigned long long)loads[i].p_memsz,
                (unsigned int)loads[i].p_flags,
                (unsigned long long)loads[i].p_align);
    }
    fputc(']', out);
}

int collector_compare_maps(const parsed_region_t *before, int count_before, const parsed_region_t *after, int count_after) {
    if (!before || !after) return -1;
    if (count_before != count_after) {
        return 1;
    }
    for (int i = 0; i < count_before; i++) {
        if (before[i].start != after[i].start ||
            before[i].end != after[i].end ||
            before[i].offset != after[i].offset ||
            before[i].inode != after[i].inode ||
            strcmp(before[i].perms, after[i].perms) != 0 ||
            strcmp(before[i].device, after[i].device) != 0 ||
            strcmp(before[i].pathname, after[i].pathname) != 0) {
            return 1;
        }
    }
    return 0;
}

void collector_classify_region(parsed_region_t *r, const char *exe_path) {
    if (!r) return;
    if (strstr(r->pathname, "[heap]")) {
        snprintf(r->category, sizeof(r->category), "heap");
    } else if (strstr(r->pathname, "[stack]")) {
        snprintf(r->category, sizeof(r->category), "stack");
    } else if (strstr(r->pathname, ".so")) {
        snprintf(r->category, sizeof(r->category), "shared_library");
    } else if (exe_path && exe_path[0] && strcmp(r->pathname, exe_path) == 0) {
        if (r->executable) {
            snprintf(r->category, sizeof(r->category), "executable");
        } else if (r->writable) {
            snprintf(r->category, sizeof(r->category), "global");
        } else {
            snprintf(r->category, sizeof(r->category), "executable");
        }
    } else if (strstr(r->pathname, "[anon") || strlen(r->pathname) == 0) {
        if (r->writable) {
            snprintf(r->category, sizeof(r->category), "heap");
        } else {
            snprintf(r->category, sizeof(r->category), "other");
        }
    } else {
        snprintf(r->category, sizeof(r->category), "other");
    }
}

int collector_parse_maps(pid_t pid, const char *exe_path, parsed_region_t **regions_out, int *count_out) {
    char maps_path[128];
    snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", (int)pid);
    FILE *fp = fopen(maps_path, "r");
    if (!fp) {
        return -1;
    }

    int capacity = 64;
    int count = 0;
    parsed_region_t *list = (parsed_region_t *)malloc(capacity * sizeof(parsed_region_t));
    if (!list) {
        fclose(fp);
        return -1;
    }

    char line[MAX_LINE];
    while (fgets(line, sizeof(line), fp)) {
        if (count >= capacity) {
            capacity *= 2;
            parsed_region_t *new_list = (parsed_region_t *)realloc(list, capacity * sizeof(parsed_region_t));
            if (!new_list) {
                free(list);
                fclose(fp);
                return -1;
            }
            list = new_list;
        }

        parsed_region_t *r = &list[count];
        memset(r, 0, sizeof(*r));

        unsigned long start = 0, end = 0, offset = 0, inode = 0;
        char perms[16] = {0};
        char dev[32] = {0};
        char path[512] = {0};

        int matched = sscanf(line, "%lx-%lx %15s %lx %31s %lu %511[^\n]",
                             &start, &end, perms, &offset, dev, &inode, path);
        if (matched < 6) {
            continue;
        }

        r->start = (uint64_t)start;
        r->end = (uint64_t)end;
        r->size = (r->end > r->start) ? (r->end - r->start) : 0;
        snprintf(r->perms, sizeof(r->perms), "%s", perms);
        r->offset = (uint64_t)offset;
        snprintf(r->device, sizeof(r->device), "%s", dev);
        r->inode = (uint64_t)inode;
        if (matched >= 7) {
            char *p = path;
            while (*p == ' ' || *p == '\t') p++;
            snprintf(r->pathname, sizeof(r->pathname), "%s", p);
        }

        r->readable = (strchr(perms, 'r') != NULL);
        r->writable = (strchr(perms, 'w') != NULL);
        r->executable = (strchr(perms, 'x') != NULL);

        collector_classify_region(r, exe_path);
        count++;
    }

    fclose(fp);
    *regions_out = list;
    *count_out = count;
    return 0;
}

int collector_filter_regions(parsed_region_t *regions, int count, const collector_config_t *cfg, int *selected_count_out) {
    if (!regions || count <= 0 || !cfg) return 0;

    size_t cumulative_bytes = 0;
    int selected = 0;

    for (int i = 0; i < count; i++) {
        parsed_region_t *r = &regions[i];
        r->is_selected = 0;

        if (!r->readable) continue;

        /* Skip special kernel virtual mappings */
        if (strcmp(r->pathname, "[vvar]") == 0 ||
            strcmp(r->pathname, "[vdso]") == 0 ||
            strcmp(r->pathname, "[vsyscall]") == 0 ||
            strcmp(r->pathname, "[usertrap]") == 0) {
            continue;
        }

        if (cfg->policy == POLICY_HEAP_STACK) {
            if (strcmp(r->category, "heap") != 0 && strcmp(r->category, "stack") != 0) {
                continue;
            }
        } else if (cfg->policy == POLICY_WRITABLE) {
            if (!r->writable) {
                continue;
            }
        }

        /* Check size bounds */
        size_t region_size = (size_t)r->size;
        if (cfg->max_region_bytes > 0 && region_size > cfg->max_region_bytes) {
            region_size = cfg->max_region_bytes;
        }

        if (cfg->max_total_bytes > 0 && cumulative_bytes + region_size > cfg->max_total_bytes) {
            break;
        }

        r->is_selected = 1;
        cumulative_bytes += region_size;
        selected++;
    }

    if (selected_count_out) {
        *selected_count_out = selected;
    }
    return selected;
}

int collector_read_region(pid_t pid, int mem_fd, int backend, uint64_t start, size_t size, void *buf, size_t *bytes_read) {
    if (!buf || size == 0) return -1;
    *bytes_read = 0;

    if (backend == BACKEND_VM_READV || backend == BACKEND_AUTO) {
        struct iovec local_iov;
        local_iov.iov_base = buf;
        local_iov.iov_len = size;

        struct iovec remote_iov;
        remote_iov.iov_base = (void *)(uintptr_t)start;
        remote_iov.iov_len = size;

        ssize_t nread = process_vm_readv(pid, &local_iov, 1, &remote_iov, 1, 0);
        if (nread >= 0) {
            *bytes_read = (size_t)nread;
            return 0;
        }
        int vm_err = errno;
        if (vm_err == EINTR && g_collector_interrupted) {
            return -1;
        }
        if (vm_err == EINTR) {
            nread = process_vm_readv(pid, &local_iov, 1, &remote_iov, 1, 0);
            if (nread >= 0) {
                *bytes_read = (size_t)nread;
                return 0;
            }
            vm_err = errno;
        }
        if (backend == BACKEND_VM_READV) {
            return -1;
        }
    }

    if (mem_fd >= 0) {
        ssize_t nread = pread(mem_fd, buf, size, (off_t)start);
        if (nread >= 0) {
            *bytes_read = (size_t)nread;
            return 0;
        }
        int pread_err = errno;
        if (pread_err == EINTR && g_collector_interrupted) {
            return -1;
        }
        if (pread_err == EINTR) {
            nread = pread(mem_fd, buf, size, (off_t)start);
            if (nread >= 0) {
                *bytes_read = (size_t)nread;
                return 0;
            }
        }
    }

    return -1;
}

static int copy_maps_file(int dir_fd, pid_t pid, const char *dest_dir) {
    char src[128], dst[2048], tmp[2048], bname[256];
    if (snprintf(src, sizeof(src), "/proc/%d/maps", (int)pid) >= (int)sizeof(src)) return -1;
    if (snprintf(dst, sizeof(dst), "%s/maps.txt", dest_dir) >= (int)sizeof(dst)) return -1;

    int tmp_fd = secure_open_temp_file(dir_fd, dest_dir, "maps.txt", tmp, sizeof(tmp), bname, sizeof(bname));
    if (tmp_fd < 0) return -1;

    FILE *in = fopen(src, "r");
    if (!in) {
        close(tmp_fd);
        if (dir_fd >= 0) unlinkat(dir_fd, bname, 0); else unlink(tmp);
        return -1;
    }
    FILE *out = fdopen(tmp_fd, "w");
    if (!out) {
        fclose(in);
        close(tmp_fd);
        if (dir_fd >= 0) unlinkat(dir_fd, bname, 0); else unlink(tmp);
        return -1;
    }

    char buf[4096];
    size_t n;
    int write_err = 0;
    while ((n = fread(buf, 1, sizeof(buf), in)) > 0) {
        if (fwrite(buf, 1, n, out) != n) {
            write_err = 1;
            break;
        }
    }
    if (ferror(in)) write_err = 1;
    fclose(in);
    if (fflush(out) != 0) write_err = 1;
    if (fsync(tmp_fd) != 0) write_err = 1;
    if (ferror(out)) write_err = 1;
    if (fclose(out) != 0) write_err = 1;

    if (write_err != 0) {
        if (dir_fd >= 0) unlinkat(dir_fd, bname, 0); else unlink(tmp);
        return -1;
    }
    if (dir_fd >= 0) {
        if (renameat(dir_fd, bname, dir_fd, "maps.txt") != 0) {
            unlinkat(dir_fd, bname, 0);
            return -1;
        }
    } else {
        if (rename(tmp, dst) != 0) {
            unlink(tmp);
            return -1;
        }
    }
    return 0;
}

static int contains_forbidden_receipt_chars(const char *s) {
    if (!s) return 0;
    while (*s) {
        if (*s == '|' || *s == '\n' || *s == '\r') return 1;
        s++;
    }
    return 0;
}

int collector_run(const collector_config_t *cfg, collector_stats_t *stats_out) {
    if (!cfg || cfg->pid <= 0) return -1;

    collector_stats_t stats;
    memset(&stats, 0, sizeof(stats));
    stats.page_size = sysconf(_SC_PAGESIZE);

    uint64_t starttime_before = 0;
    if (collector_get_process_starttime(cfg->pid, &starttime_before) < 0) {
        stats.process_exited = 1;
        snprintf(stats.status, sizeof(stats.status), "PROCESS_EXITED");
        if (stats_out) *stats_out = stats;
        return -1;
    }
    stats.process_starttime = starttime_before;

    /* Architecture detection */
    struct utsname uts;
    if (uname(&uts) == 0) {
        snprintf(stats.arch, sizeof(stats.arch), "%s", uts.machine);
    } else {
        snprintf(stats.arch, sizeof(stats.arch), "unknown");
    }

    /* ELF class and endianness */
    if (sizeof(void *) == 8) {
        snprintf(stats.elf_class, sizeof(stats.elf_class), "ELF64");
    } else {
        snprintf(stats.elf_class, sizeof(stats.elf_class), "ELF32");
    }
    /* Uncertainty-first: leave endianness UNKNOWN until analyzed offline */
    snprintf(stats.endianness, sizeof(stats.endianness), "UNKNOWN");

    char exe_path[1024] = {0};
    collector_get_exe_path(cfg->pid, exe_path, sizeof(exe_path));

    parsed_region_t *regions = NULL;
    int region_count = 0;
    if (collector_parse_maps(cfg->pid, exe_path, &regions, &region_count) < 0) {
        if (errno == EACCES || errno == EPERM) {
            snprintf(stats.status, sizeof(stats.status), "PERMISSION_DENIED");
        } else if (errno == ENOENT) {
            stats.process_exited = 1;
            snprintf(stats.status, sizeof(stats.status), "PROCESS_EXITED");
        } else {
            snprintf(stats.status, sizeof(stats.status), "FAILED");
        }
        if (stats_out) *stats_out = stats;
        return -1;
    }
    stats.regions_found = region_count;

    int selected_count = 0;
    collector_filter_regions(regions, region_count, cfg, &selected_count);
    stats.regions_requested = selected_count;
    for (int i = 0; i < region_count; i++) {
        if (regions[i].is_selected) {
            size_t r_req = (size_t)regions[i].size;
            if (cfg->max_region_bytes > 0 && r_req > cfg->max_region_bytes) {
                r_req = cfg->max_region_bytes;
            }
            stats.bytes_requested += r_req;
        }
    }

    /* Setup output directory */
    char out_dir[1024] = {0};
    if (cfg->output_dir[0]) {
        if (snprintf(out_dir, sizeof(out_dir), "%s", cfg->output_dir) >= (int)sizeof(out_dir)) {
            snprintf(stats.status, sizeof(stats.status), "FAILED");
            if (stats_out) *stats_out = stats;
            free(regions);
            return -1;
        }
    } else {
        if (snprintf(out_dir, sizeof(out_dir), "raw_snapshot_%d", (int)cfg->pid) >= (int)sizeof(out_dir)) {
            snprintf(stats.status, sizeof(stats.status), "FAILED");
            if (stats_out) *stats_out = stats;
            free(regions);
            return -1;
        }
    }
    if (mkdir(out_dir, 0755) != 0 && errno != EEXIST) {
        if (cfg->verbose) {
            fprintf(stderr, "[debug] Failed to create output directory '%s': %s\n", out_dir, strerror(errno));
        }
        snprintf(stats.status, sizeof(stats.status), "FAILED");
        if (stats_out) *stats_out = stats;
        free(regions);
        return -1;
    }

    /* Acquire exclusive advisory lock on output directory to prevent concurrent collision (Fail-closed) */
    char lock_path[2048] = {0};
    int lock_fd = -1;
    if (snprintf(lock_path, sizeof(lock_path), "%s/.collector.lock", out_dir) >= (int)sizeof(lock_path)) {
        if (cfg->verbose) {
            fprintf(stderr, "[debug] Lock path construction truncated: %s\n", out_dir);
        }
        snprintf(stats.status, sizeof(stats.status), "FAILED");
        if (stats_out) *stats_out = stats;
        free(regions);
        return -1;
    }

    /* Open lock file with O_NOFOLLOW to reject symlink redirection */
    lock_fd = open(lock_path, O_CREAT | O_RDWR | O_NOFOLLOW, 0644);
    if (lock_fd < 0) {
        if (cfg->verbose) {
            fprintf(stderr, "[debug] Failed opening lock file '%s': %s\n", lock_path, strerror(errno));
        }
        snprintf(stats.status, sizeof(stats.status), "FAILED");
        if (stats_out) *stats_out = stats;
        free(regions);
        return -1;
    }

    struct flock fl;
    memset(&fl, 0, sizeof(fl));
    fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    fl.l_start = 0;
    fl.l_len = 0;
    if (fcntl(lock_fd, F_SETLK, &fl) < 0) {
        if (cfg->verbose) {
            fprintf(stderr, "[debug] Output directory '%s' is locked by another collector process: %s\n", out_dir, strerror(errno));
        }
        close(lock_fd);
        snprintf(stats.status, sizeof(stats.status), "FAILED");
        if (stats_out) *stats_out = stats;
        free(regions);
        return -1;
    }

    /* Open output directory FD to pin directory identity against parent-replacement races */
    int dir_fd = open(out_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir_fd < 0) {
        if (cfg->verbose) {
            fprintf(stderr, "[debug] Failed opening snapshot directory '%s': %s\n", out_dir, strerror(errno));
        }
        snprintf(stats.status, sizeof(stats.status), "FAILED");
        close(lock_fd);
        if (stats_out) *stats_out = stats;
        free(regions);
        return -1;
    }

    /* Invalidate any existing metadata.json from a prior snapshot to prevent stale reads if interrupted */
    if (unlinkat(dir_fd, "metadata.json", 0) != 0 && errno != ENOENT) {
        if (cfg->verbose) {
            fprintf(stderr, "[debug] Failed invalidating existing metadata in '%s': %s\n", out_dir, strerror(errno));
        }
        snprintf(stats.status, sizeof(stats.status), "FAILED");
        close(dir_fd);
        close(lock_fd);
        if (stats_out) *stats_out = stats;
        free(regions);
        return -1;
    }

    if (mkdirat(dir_fd, "memory", 0755) != 0 && errno != EEXIST) {
        if (cfg->verbose) {
            fprintf(stderr, "[debug] Failed to create memory directory in '%s': %s\n", out_dir, strerror(errno));
        }
        snprintf(stats.status, sizeof(stats.status), "FAILED");
        close(dir_fd);
        close(lock_fd);
        if (stats_out) *stats_out = stats;
        free(regions);
        return -1;
    }

    if (copy_maps_file(dir_fd, cfg->pid, out_dir) != 0) {
        if (cfg->verbose) {
            fprintf(stderr, "[debug] Failed copying /proc/%d/maps to '%s/maps.txt'\n", (int)cfg->pid, out_dir);
        }
        snprintf(stats.status, sizeof(stats.status), "FAILED");
        close(dir_fd);
        close(lock_fd);
        if (stats_out) *stats_out = stats;
        free(regions);
        return -1;
    }

    /* Open /proc/<pid>/mem if pread is used */
    char mem_path[128] = {0};
    snprintf(mem_path, sizeof(mem_path), "/proc/%d/mem", (int)cfg->pid);
    int mem_fd = open(mem_path, O_RDONLY);
    if (cfg->verbose) {
        fprintf(stderr, "[debug] open(%s) = %d (errno=%d: %s)\n", mem_path, mem_fd, errno, strerror(errno));
    }

    snprintf(stats.backend_used, sizeof(stats.backend_used), "%s",
             (cfg->backend == BACKEND_PROC_MEM) ? "pread" : "process_vm_readv");

    /* Allocate buffer for reading */
    size_t chunk_buf_size = 4 * 1024 * 1024; /* 4 MB initial buffer */
    void *buf = malloc(chunk_buf_size);
    if (!buf) {
        if (mem_fd >= 0) close(mem_fd);
        close(dir_fd);
        close(lock_fd);
        free(regions);
        return -1;
    }

    char manifest_tmp[2048] = {0};
    char manifest_bname[256] = {0};
    int manifest_tmp_fd = secure_open_temp_file(dir_fd, out_dir, "manifest.json", manifest_tmp, sizeof(manifest_tmp), manifest_bname, sizeof(manifest_bname));
    if (manifest_tmp_fd < 0) {
        snprintf(stats.status, sizeof(stats.status), "FAILED");
        if (mem_fd >= 0) close(mem_fd);
        close(dir_fd);
        close(lock_fd);
        free(buf);
        free(regions);
        if (stats_out) *stats_out = stats;
        return -1;
    }
    FILE *f_manifest = fdopen(manifest_tmp_fd, "w");
    if (!f_manifest) {
        close(manifest_tmp_fd);
        unlinkat(dir_fd, manifest_bname, 0);
        snprintf(stats.status, sizeof(stats.status), "FAILED");
        if (mem_fd >= 0) close(mem_fd);
        close(dir_fd);
        close(lock_fd);
        free(buf);
        free(regions);
        if (stats_out) *stats_out = stats;
        return -1;
    }
    int manifest_write_fail = (fprintf(f_manifest, "[\n") < 0);

    stats.capture_start_ns = get_time_ns();
    int manifest_idx = 0;
    for (int i = 0; i < region_count; i++) {
        parsed_region_t *r = &regions[i];
        if (!r->is_selected) continue;

        if (g_collector_interrupted) {
            stats.timed_out = 1;
            break;
        }

        /* Enforce timeout if configured */
        if (cfg->timeout_ms > 0) {
            int64_t now_ns = get_time_ns();
            int64_t elapsed_ms = (now_ns - stats.capture_start_ns) / 1000000LL;
            if (elapsed_ms >= (int64_t)cfg->timeout_ms) {
                stats.timed_out = 1;
                if (cfg->verbose) {
                    fprintf(stderr, "[debug] Timeout of %u ms reached during capture (elapsed: %lld ms)\n",
                            cfg->timeout_ms, (long long)elapsed_ms);
                }
                break;
            }
        }

        size_t to_read = (size_t)r->size;
        if (cfg->max_region_bytes > 0 && to_read > cfg->max_region_bytes) {
            to_read = cfg->max_region_bytes;
        }

        if (to_read > chunk_buf_size) {
            void *new_buf = realloc(buf, to_read);
            if (new_buf) {
                buf = new_buf;
                chunk_buf_size = to_read;
            } else {
                to_read = chunk_buf_size;
            }
        }

        /* Read region in 1MB chunks to ensure timeout enforcement during large region reads */
        const size_t step_limit = 1024 * 1024; /* 1 MB */
        size_t total_nread = 0;
        int read_error = 0;

        while (total_nread < to_read) {
            if (g_collector_interrupted) {
                stats.timed_out = 1;
                break;
            }
            if (cfg->timeout_ms > 0) {
                int64_t now_ns = get_time_ns();
                int64_t elapsed_ms = (now_ns - stats.capture_start_ns) / 1000000LL;
                if (elapsed_ms >= (int64_t)cfg->timeout_ms) {
                    stats.timed_out = 1;
                    if (cfg->verbose) {
                        fprintf(stderr, "[debug] Timeout of %u ms reached during chunk read (elapsed: %lld ms)\n",
                                cfg->timeout_ms, (long long)elapsed_ms);
                    }
                    break;
                }
            }

            size_t step = to_read - total_nread;
            if (step > step_limit) {
                step = step_limit;
            }

            size_t chunk_nread = 0;
            int step_res = collector_read_region(cfg->pid, mem_fd, cfg->backend, r->start + total_nread, step, (char *)buf + total_nread, &chunk_nread);
            if (step_res < 0 || chunk_nread == 0) {
                read_error = 1;
                break;
            }
            total_nread += chunk_nread;
            if (chunk_nread < step) {
                /* Partial read inside chunk */
                break;
            }
        }

        if (cfg->verbose && manifest_idx < 3) {
            fprintf(stderr, "[debug] region 0x%llx-0x%llx to_read=%zu total_nread=%zu read_error=%d errno=%d (%s)\n",
                   (unsigned long long)r->start, (unsigned long long)r->end, to_read, total_nread, read_error, errno, strerror(errno));
        }

        manifest_idx++;
        char rel_bin_file[128] = {0};
        snprintf(rel_bin_file, sizeof(rel_bin_file), "memory/region_%06d.bin", manifest_idx);

        const char *status_str = "COMPLETE";
        const char *error_str = "null";
        char err_buf[64] = {0};

        if (total_nread == 0) {
            stats.failed_reads++;
            status_str = "FAILED";
            snprintf(err_buf, sizeof(err_buf), "\"EFAULT_OR_READ_ERROR\"");
            error_str = err_buf;
        } else {
            char full_bin_path[2048] = {0};
            int path_constructed = 0;
            int bin_err = 0;
            int file_opened = 0;

            if (snprintf(full_bin_path, sizeof(full_bin_path), "%s/%s", out_dir, rel_bin_file) < (int)sizeof(full_bin_path)) {
                path_constructed = 1;
            }

            if (!path_constructed) {
                stats.failed_reads++;
                status_str = "FAILED";
                snprintf(err_buf, sizeof(err_buf), "\"PATH_CONSTRUCTION_FAILED\"");
                error_str = err_buf;
            } else {
                int bin_flags = O_WRONLY | O_CREAT | O_TRUNC;
#ifdef O_NOFOLLOW
                bin_flags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
                bin_flags |= O_CLOEXEC;
#endif
                int bin_fd = openat(dir_fd, rel_bin_file, bin_flags, 0644);
                if (bin_fd < 0) {
                    bin_err = 1;
                } else {
                    file_opened = 1;
                    size_t written = 0;
                    while (written < total_nread) {
                        ssize_t nw = write(bin_fd, (const char *)buf + written, total_nread - written);
                        if (nw <= 0) {
                            if (nw < 0 && (errno == EINTR || errno == EAGAIN)) continue;
                            bin_err = 1;
                            break;
                        }
                        written += (size_t)nw;
                    }
                    if (close(bin_fd) != 0) {
                        bin_err = 1;
                    }
                }

                if (bin_err) {
                    if (file_opened) {
                        unlinkat(dir_fd, rel_bin_file, 0);
                    }
                    stats.failed_reads++;
                    status_str = "FAILED";
                    snprintf(err_buf, sizeof(err_buf), "\"BIN_WRITE_FAILED\"");
                    error_str = err_buf;
                } else if (total_nread < to_read) {
                    stats.partial_reads++;
                    stats.bytes_captured += total_nread;
                    stats.regions_captured++;
                    status_str = "PARTIAL";
                    snprintf(err_buf, sizeof(err_buf), "\"PARTIAL_READ_%zu_OF_%zu\"", total_nread, to_read);
                    error_str = err_buf;
                } else {
                    stats.bytes_captured += total_nread;
                    stats.regions_captured++;
                    status_str = "COMPLETE";
                    error_str = "null";
                }
            }
        }

        if (f_manifest) {
            char esc_path[1024] = {0};
            escape_json_string(r->pathname, esc_path, sizeof(esc_path));

            if (fprintf(f_manifest, "%s    {\n", (manifest_idx > 1) ? ",\n" : "") < 0) manifest_write_fail = 1;
            if (fprintf(f_manifest, "      \"region_id\": \"R%06d\",\n", manifest_idx) < 0) manifest_write_fail = 1;
            if (fprintf(f_manifest, "      \"start\": \"0x%llx\",\n", (unsigned long long)r->start) < 0) manifest_write_fail = 1;
            if (fprintf(f_manifest, "      \"end\": \"0x%llx\",\n", (unsigned long long)r->end) < 0) manifest_write_fail = 1;
            if (fprintf(f_manifest, "      \"start_addr\": %llu,\n", (unsigned long long)r->start) < 0) manifest_write_fail = 1;
            if (fprintf(f_manifest, "      \"end_addr\": %llu,\n", (unsigned long long)r->end) < 0) manifest_write_fail = 1;
            if (fprintf(f_manifest, "      \"size\": %llu,\n", (unsigned long long)r->size) < 0) manifest_write_fail = 1;
            if (fprintf(f_manifest, "      \"permissions\": \"%s\",\n", r->perms) < 0) manifest_write_fail = 1;
            if (fprintf(f_manifest, "      \"category\": \"%s\",\n", r->category) < 0) manifest_write_fail = 1;
            if (fprintf(f_manifest, "      \"pathname\": \"%s\",\n", esc_path) < 0) manifest_write_fail = 1;
            if (fprintf(f_manifest, "      \"requested\": %llu,\n", (unsigned long long)to_read) < 0) manifest_write_fail = 1;
            if (fprintf(f_manifest, "      \"captured\": %llu,\n", (unsigned long long)((strcmp(status_str, "FAILED") == 0) ? 0 : total_nread)) < 0) manifest_write_fail = 1;
            if (fprintf(f_manifest, "      \"status\": \"%s\",\n", status_str) < 0) manifest_write_fail = 1;
            if (fprintf(f_manifest, "      \"filename\": \"%s\",\n", (strcmp(status_str, "FAILED") != 0 && total_nread > 0) ? rel_bin_file : "") < 0) manifest_write_fail = 1;
            if (fprintf(f_manifest, "      \"error\": %s\n", error_str) < 0) manifest_write_fail = 1;
            if (fprintf(f_manifest, "    }") < 0) manifest_write_fail = 1;
        }

        if (stats.timed_out) {
            /* Record remaining requested regions as TIMEOUT/FAILED in manifest so manifest contains all requested regions */
            for (int k = i + 1; k < region_count; k++) {
                parsed_region_t *rk = &regions[k];
                if (!rk->is_selected) continue;
                manifest_idx++;
                size_t req_k = (size_t)rk->size;
                if (cfg->max_region_bytes > 0 && req_k > cfg->max_region_bytes) {
                    req_k = cfg->max_region_bytes;
                }
                char esc_path_k[1024] = {0};
                escape_json_string(rk->pathname, esc_path_k, sizeof(esc_path_k));

                if (fprintf(f_manifest, ",\n    {\n") < 0) manifest_write_fail = 1;
                if (fprintf(f_manifest, "      \"region_id\": \"R%06d\",\n", manifest_idx) < 0) manifest_write_fail = 1;
                if (fprintf(f_manifest, "      \"start\": \"0x%llx\",\n", (unsigned long long)rk->start) < 0) manifest_write_fail = 1;
                if (fprintf(f_manifest, "      \"end\": \"0x%llx\",\n", (unsigned long long)rk->end) < 0) manifest_write_fail = 1;
                if (fprintf(f_manifest, "      \"start_addr\": %llu,\n", (unsigned long long)rk->start) < 0) manifest_write_fail = 1;
                if (fprintf(f_manifest, "      \"end_addr\": %llu,\n", (unsigned long long)rk->end) < 0) manifest_write_fail = 1;
                if (fprintf(f_manifest, "      \"size\": %llu,\n", (unsigned long long)rk->size) < 0) manifest_write_fail = 1;
                if (fprintf(f_manifest, "      \"permissions\": \"%s\",\n", rk->perms) < 0) manifest_write_fail = 1;
                if (fprintf(f_manifest, "      \"category\": \"%s\",\n", rk->category) < 0) manifest_write_fail = 1;
                if (fprintf(f_manifest, "      \"pathname\": \"%s\",\n", esc_path_k) < 0) manifest_write_fail = 1;
                if (fprintf(f_manifest, "      \"requested\": %llu,\n", (unsigned long long)req_k) < 0) manifest_write_fail = 1;
                if (fprintf(f_manifest, "      \"captured\": 0,\n") < 0) manifest_write_fail = 1;
                if (fprintf(f_manifest, "      \"status\": \"FAILED\",\n") < 0) manifest_write_fail = 1;
                if (fprintf(f_manifest, "      \"filename\": \"\",\n") < 0) manifest_write_fail = 1;
                if (fprintf(f_manifest, "      \"error\": \"TIMEOUT\"\n") < 0) manifest_write_fail = 1;
                if (fprintf(f_manifest, "    }") < 0) manifest_write_fail = 1;
                stats.failed_reads++;
            }
            break;
        }
    }

    int manifest_err = 0;
    if (f_manifest) {
        if (fprintf(f_manifest, "\n  ]\n") < 0) manifest_write_fail = 1;
        if (fflush(f_manifest) != 0) manifest_write_fail = 1;
        if (fsync(manifest_tmp_fd) != 0 && errno != EINVAL && errno != ENOTSUP && errno != EOPNOTSUPP && errno != ENOSYS) manifest_write_fail = 1;
        int fr_err = (ferror(f_manifest) != 0);
        int cl_err = (fclose(f_manifest) != 0);
        if (manifest_write_fail || fr_err || cl_err) {
            manifest_err = 1;
            unlinkat(dir_fd, manifest_bname, 0);
        } else {
            if (renameat(dir_fd, manifest_bname, dir_fd, "manifest.json") != 0) {
                manifest_err = 1;
                unlinkat(dir_fd, manifest_bname, 0);
            } else {
                int man_fd = openat(dir_fd, "manifest.json", O_RDONLY | O_CLOEXEC);
                if (man_fd >= 0) {
                    if (sha256_file_fd(man_fd, stats.manifest_digest) != 0) {
                        manifest_err = 1;
                        unlinkat(dir_fd, "manifest.json", 0);
                    }
                    close(man_fd);
                } else {
                    manifest_err = 1;
                }
                collector_read_elf_build_id(exe_path, stats.elf_build_id, sizeof(stats.elf_build_id));
            }
        }
    } else {
        manifest_err = 1;
    }

    stats.capture_end_ns = get_time_ns();
    stats.duration_us = (double)(stats.capture_end_ns - stats.capture_start_ns) / 1000.0;

    if (stats.timed_out) {
        snprintf(stats.status, sizeof(stats.status), (stats.regions_captured > 0) ? "PARTIAL" : "TIMEOUT");
    } else if (stats.failed_reads == stats.regions_requested && stats.regions_requested > 0) {
        snprintf(stats.status, sizeof(stats.status), "FAILED");
    } else if (stats.partial_reads > 0 || stats.failed_reads > 0) {
        snprintf(stats.status, sizeof(stats.status), "PARTIAL");
    } else {
        snprintf(stats.status, sizeof(stats.status), "COMPLETE");
    }

    /* Check process starttime after capture to detect PID recycling / exit */
    uint64_t starttime_after = 0;
    if (collector_get_process_starttime(cfg->pid, &starttime_after) < 0 || starttime_after != starttime_before) {
        stats.process_exited = 1;
        snprintf(stats.status, sizeof(stats.status), "PROCESS_EXITED");
    }

    /* Check maps after capture to detect concurrent mmap/munmap/mprotect race */
    parsed_region_t *regions_after = NULL;
    int region_count_after = 0;
    if (collector_parse_maps(cfg->pid, exe_path, &regions_after, &region_count_after) == 0) {
        int cmp = collector_compare_maps(regions, region_count, regions_after, region_count_after);
        if (cmp != 0) {
            stats.mapping_race_detected = 1;
            if (strcmp(stats.status, "PROCESS_EXITED") != 0) {
                snprintf(stats.status, sizeof(stats.status), "PARTIAL");
            }
        }
        free(regions_after);
    } else {
        stats.mapping_race_detected = 1;
        if (strcmp(stats.status, "PROCESS_EXITED") != 0) {
            snprintf(stats.status, sizeof(stats.status), "PARTIAL");
        }
    }

    /* Write maps.json atomically */
    char maps_json_tmp[2048] = {0};
    char maps_bname[256] = {0};
    int maps_err = 0;
    int maps_write_fail = 0;
    int maps_tmp_fd = secure_open_temp_file(dir_fd, out_dir, "maps.json", maps_json_tmp, sizeof(maps_json_tmp), maps_bname, sizeof(maps_bname));
    if (maps_tmp_fd < 0) {
        maps_err = 1;
    } else {
        FILE *f_maps = fdopen(maps_tmp_fd, "w");
        if (!f_maps) {
            close(maps_tmp_fd);
            unlinkat(dir_fd, maps_bname, 0);
            maps_err = 1;
        } else {
            if (fprintf(f_maps, "[\n") < 0) maps_write_fail = 1;
            for (int i = 0; i < region_count; i++) {
                parsed_region_t *r = &regions[i];
                char esc_path[1024] = {0};
                escape_json_string(r->pathname, esc_path, sizeof(esc_path));

                if (fprintf(f_maps, "%s    {\n", (i > 0) ? ",\n" : "") < 0) maps_write_fail = 1;
                if (fprintf(f_maps, "      \"start\": \"0x%llx\",\n", (unsigned long long)r->start) < 0) maps_write_fail = 1;
                if (fprintf(f_maps, "      \"end\": \"0x%llx\",\n", (unsigned long long)r->end) < 0) maps_write_fail = 1;
                if (fprintf(f_maps, "      \"start_addr\": %llu,\n", (unsigned long long)r->start) < 0) maps_write_fail = 1;
                if (fprintf(f_maps, "      \"end_addr\": %llu,\n", (unsigned long long)r->end) < 0) maps_write_fail = 1;
                if (fprintf(f_maps, "      \"size\": %llu,\n", (unsigned long long)r->size) < 0) maps_write_fail = 1;
                if (fprintf(f_maps, "      \"permissions\": \"%s\",\n", r->perms) < 0) maps_write_fail = 1;
                if (fprintf(f_maps, "      \"offset\": %llu,\n", (unsigned long long)r->offset) < 0) maps_write_fail = 1;
                if (fprintf(f_maps, "      \"device\": \"%s\",\n", r->device) < 0) maps_write_fail = 1;
                if (fprintf(f_maps, "      \"inode\": %llu,\n", (unsigned long long)r->inode) < 0) maps_write_fail = 1;
                if (fprintf(f_maps, "      \"pathname\": \"%s\",\n", esc_path) < 0) maps_write_fail = 1;
                if (fprintf(f_maps, "      \"readable\": %s,\n", r->readable ? "true" : "false") < 0) maps_write_fail = 1;
                if (fprintf(f_maps, "      \"writable\": %s,\n", r->writable ? "true" : "false") < 0) maps_write_fail = 1;
                if (fprintf(f_maps, "      \"executable\": %s,\n", r->executable ? "true" : "false") < 0) maps_write_fail = 1;
                if (fprintf(f_maps, "      \"category\": \"%s\",\n", r->category) < 0) maps_write_fail = 1;
                if (fprintf(f_maps, "      \"kind\": \"%s\"\n", r->category) < 0) maps_write_fail = 1;
                if (fprintf(f_maps, "    }") < 0) maps_write_fail = 1;
            }
            if (fprintf(f_maps, "\n  ]\n") < 0) maps_write_fail = 1;
            if (fflush(f_maps) != 0) maps_write_fail = 1;
            if (fsync(maps_tmp_fd) != 0 && errno != EINVAL && errno != ENOTSUP && errno != EOPNOTSUPP && errno != ENOSYS) maps_write_fail = 1;
            int fr_err = (ferror(f_maps) != 0);
            int cl_err = (fclose(f_maps) != 0);
            if (maps_write_fail || fr_err || cl_err) {
                maps_err = 1;
                unlinkat(dir_fd, maps_bname, 0);
            } else {
                if (renameat(dir_fd, maps_bname, dir_fd, "maps.json") != 0) {
                    maps_err = 1;
                    unlinkat(dir_fd, maps_bname, 0);
                }
            }
        }
    }

    /* Write receipt.json atomically if signing key is provided */
    int receipt_err = 0;
    if (cfg->signing_key[0] != '\0' && !manifest_err && !maps_err) {
        char receipt_json_tmp[2048] = {0};
        char receipt_bname[256] = {0};
        int receipt_write_fail = 0;
        int receipt_tmp_fd = secure_open_temp_file(dir_fd, out_dir, "receipt.json", receipt_json_tmp, sizeof(receipt_json_tmp), receipt_bname, sizeof(receipt_bname));
        if (receipt_tmp_fd < 0) {
            receipt_err = 1;
        } else {
            FILE *f_rcpt = fdopen(receipt_tmp_fd, "w");
            if (!f_rcpt) {
                close(receipt_tmp_fd);
                unlinkat(dir_fd, receipt_bname, 0);
                receipt_err = 1;
            } else {
                time_t now_sec = time(NULL);
                struct tm tm_utc;
                gmtime_r(&now_sec, &tm_utc);
                char issued_at[64];
                strftime(issued_at, sizeof(issued_at), "%Y-%m-%dT%H:%M:%SZ", &tm_utc);

                snprintf(stats.receipt_id, sizeof(stats.receipt_id), "lrcpt_%llx%04x",
                         (unsigned long long)get_time_ns(), (unsigned int)(rand() & 0xffff));

                const char *key_id = cfg->signing_key_id[0] ? cfg->signing_key_id : "default";
                const char *sess_id = cfg->session_id[0] ? cfg->session_id : (cfg->snapshot_id[0] ? cfg->snapshot_id : "SESSION_0");
                char start_time_str[32];
                snprintf(start_time_str, sizeof(start_time_str), "%llu", (unsigned long long)stats.process_starttime);

                if (contains_forbidden_receipt_chars(exe_path) ||
                    contains_forbidden_receipt_chars(sess_id) ||
                    contains_forbidden_receipt_chars(stats.receipt_id) ||
                    contains_forbidden_receipt_chars(stats.elf_build_id) ||
                    contains_forbidden_receipt_chars(stats.manifest_digest) ||
                    contains_forbidden_receipt_chars(key_id) ||
                    contains_forbidden_receipt_chars(start_time_str)) {
                    if (cfg->verbose) {
                        fprintf(stderr, "[debug] receipt field contains forbidden delimiter; refusing receipt generation\n");
                    }
                    receipt_err = 1;
                    fclose(f_rcpt);
                    unlinkat(dir_fd, receipt_bname, 0);
                } else {
                    char canonical[4096];
                    snprintf(canonical, sizeof(canonical),
                             "LIVE_RECEIPT|v2|%s|%s|%d|%s|%s|%s|%s|%s|%s|%s|%s",
                             stats.receipt_id,
                             sess_id,
                             (int)cfg->pid,
                             start_time_str,
                             exe_path,
                             stats.elf_build_id,
                             "live_collector",
                             stats.manifest_digest,
                             "TRUE",
                             issued_at,
                             key_id);

                    char sig[65];
                    hmac_sha256_hex(cfg->signing_key, strlen(cfg->signing_key), canonical, strlen(canonical), sig);

                    char esc_rcpt_exe[1024] = {0};
                    escape_json_string(exe_path, esc_rcpt_exe, sizeof(esc_rcpt_exe));

                    if (fprintf(f_rcpt, "{\n") < 0) receipt_write_fail = 1;
                    if (fprintf(f_rcpt, "  \"version\": \"v2\",\n") < 0) receipt_write_fail = 1;
                    if (fprintf(f_rcpt, "  \"receipt_id\": \"%s\",\n", stats.receipt_id) < 0) receipt_write_fail = 1;
                    if (fprintf(f_rcpt, "  \"session_id\": \"%s\",\n", sess_id) < 0) receipt_write_fail = 1;
                    if (fprintf(f_rcpt, "  \"pid\": %d,\n", (int)cfg->pid) < 0) receipt_write_fail = 1;
                    if (fprintf(f_rcpt, "  \"executable_path\": \"%s\",\n", esc_rcpt_exe) < 0) receipt_write_fail = 1;
                    if (stats.elf_build_id[0]) {
                        if (fprintf(f_rcpt, "  \"build_id\": \"%s\",\n", stats.elf_build_id) < 0) receipt_write_fail = 1;
                    } else {
                        if (fprintf(f_rcpt, "  \"build_id\": null,\n") < 0) receipt_write_fail = 1;
                    }
                    if (fprintf(f_rcpt, "  \"capture_source\": \"live_collector\",\n") < 0) receipt_write_fail = 1;
                    if (fprintf(f_rcpt, "  \"manifest_digest\": \"%s\",\n", stats.manifest_digest) < 0) receipt_write_fail = 1;
                    if (fprintf(f_rcpt, "  \"integrity_validated\": true,\n") < 0) receipt_write_fail = 1;
                    if (fprintf(f_rcpt, "  \"issued_at\": \"%s\",\n", issued_at) < 0) receipt_write_fail = 1;
                    if (fprintf(f_rcpt, "  \"process_start_time\": \"%s\",\n", start_time_str) < 0) receipt_write_fail = 1;
                    if (fprintf(f_rcpt, "  \"signature\": \"%s\",\n", sig) < 0) receipt_write_fail = 1;
                    if (fprintf(f_rcpt, "  \"key_id\": \"%s\",\n", key_id) < 0) receipt_write_fail = 1;
                    if (fprintf(f_rcpt, "  \"provenance_class\": \"LIVE_RUNTIME_CAPTURE\"\n") < 0) receipt_write_fail = 1;
                    if (fprintf(f_rcpt, "}\n") < 0) receipt_write_fail = 1;

                    if (fflush(f_rcpt) != 0) receipt_write_fail = 1;
                    if (fsync(receipt_tmp_fd) != 0 && errno != EINVAL && errno != ENOTSUP && errno != EOPNOTSUPP && errno != ENOSYS) receipt_write_fail = 1;
                    int fr_err = (ferror(f_rcpt) != 0);
                    int cl_err = (fclose(f_rcpt) != 0);
                    if (receipt_write_fail || fr_err || cl_err) {
                        receipt_err = 1;
                        unlinkat(dir_fd, receipt_bname, 0);
                    } else {
                        if (renameat(dir_fd, receipt_bname, dir_fd, "receipt.json") != 0) {
                            receipt_err = 1;
                            unlinkat(dir_fd, receipt_bname, 0);
                        } else {
                            stats.receipt_issued = 1;
                        }
                    }
                    secure_memzero(canonical, sizeof(canonical));
                    secure_memzero(sig, sizeof(sig));
                }
            }
        }
    }

    /* Artifact Directory Fsync: fsync dir_fd before publishing metadata.json */
    int artifact_dir_fsync_err = 0;
    if (fsync(dir_fd) != 0 && errno != EINVAL && errno != ENOTSUP && errno != EOPNOTSUPP && errno != ENOSYS) {
        if (cfg->verbose) {
            fprintf(stderr, "[debug] fsync on directory '%s' before metadata publication failed: %s\n", out_dir, strerror(errno));
        }
        artifact_dir_fsync_err = 1;
    }

    if (manifest_err || maps_err || receipt_err || artifact_dir_fsync_err) {
        snprintf(stats.status, sizeof(stats.status), "FAILED");
        if (mem_fd >= 0) close(mem_fd);
        if (dir_fd >= 0) close(dir_fd);
        if (lock_fd >= 0) close(lock_fd);
        free(buf);
        free(regions);
        if (stats_out) *stats_out = stats;
        return -1;
    }

    /* Write metadata.json atomically as the final commit barrier */
    char meta_json_tmp[2048] = {0};
    char meta_bname[256] = {0};
    int meta_err = 0;
    int meta_write_fail = 0;
    int meta_tmp_fd = secure_open_temp_file(dir_fd, out_dir, "metadata.json", meta_json_tmp, sizeof(meta_json_tmp), meta_bname, sizeof(meta_bname));
    if (meta_tmp_fd < 0) {
        meta_err = 1;
    } else {
        FILE *f_meta = fdopen(meta_tmp_fd, "w");
        if (!f_meta) {
            close(meta_tmp_fd);
            unlinkat(dir_fd, meta_bname, 0);
            meta_err = 1;
        } else {
            char esc_bin[1024] = {0};
            escape_json_string(exe_path, esc_bin, sizeof(esc_bin));
            const char *snap_id = cfg->snapshot_id[0] ? cfg->snapshot_id : "RAW_CAPTURE";
            int is_success = (strcmp(stats.status, "COMPLETE") == 0 || strcmp(stats.status, "PARTIAL") == 0);
            int is_committed = (!manifest_err && !maps_err && !artifact_dir_fsync_err && is_success);
            int64_t commit_ts = get_time_ns();

            if (fprintf(f_meta, "{\n") < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"success\": %s,\n", is_success ? "true" : "false") < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"committed\": %s,\n", is_committed ? "true" : "false") < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"commit_timestamp_ns\": %lld,\n", (long long)commit_ts) < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"snapshot_id\": \"%s\",\n", snap_id) < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"pid\": %d,\n", (int)cfg->pid) < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"binary\": \"%s\",\n", esc_bin) < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"timestamp_ns\": %lld,\n", (long long)stats.capture_start_ns) < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"capture_mode\": \"LOW_IMPACT_NATIVE_COLLECTOR\",\n") < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"backend\": \"%s\",\n", stats.backend_used) < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"architecture\": \"%s\",\n", stats.arch) < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"endianness\": \"%s\",\n", stats.endianness) < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"elf_class\": \"%s\",\n", stats.elf_class) < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"page_size\": %ld,\n", stats.page_size) < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"status\": \"%s\",\n", stats.status) < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"timed_out\": %s,\n", stats.timed_out ? "true" : "false") < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"timeout_ms\": %u,\n", cfg->timeout_ms) < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"mapping_race_detected\": %s,\n", stats.mapping_race_detected ? "true" : "false") < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"process_exited\": %s,\n", stats.process_exited ? "true" : "false") < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"process_starttime\": %llu,\n", (unsigned long long)stats.process_starttime) < 0) meta_write_fail = 1;
            if (stats.manifest_digest[0]) {
                if (fprintf(f_meta, "  \"manifest_digest\": \"%s\",\n", stats.manifest_digest) < 0) meta_write_fail = 1;
            }
            if (stats.elf_build_id[0]) {
                if (fprintf(f_meta, "  \"build_id\": \"%s\",\n", stats.elf_build_id) < 0) meta_write_fail = 1;
            }
            if (stats.receipt_issued) {
                if (fprintf(f_meta, "  \"receipt_issued\": true,\n") < 0) meta_write_fail = 1;
            }
            if (fprintf(f_meta, "  \"capture\": {\n") < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "    \"backend\": \"%s\",\n", stats.backend_used) < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "    \"process_stop\": false,\n") < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "    \"ptrace\": false,\n") < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "    \"sigstop\": false,\n") < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "    \"sigcont\": false\n") < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  },\n") < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"regions\": %d,\n", stats.regions_captured) < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"regions_requested\": %d,\n", stats.regions_requested) < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"bytes_requested\": %zu,\n", stats.bytes_requested) < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"bytes_captured\": %zu,\n", stats.bytes_captured) < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"partial_reads\": %d,\n", stats.partial_reads) < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"failed_reads\": %d,\n", stats.failed_reads) < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"duration_us\": %.2f,\n", stats.duration_us) < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"duration_ms\": %.3f,\n", stats.duration_us / 1000.0) < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"capture_start_ns\": %lld,\n", (long long)stats.capture_start_ns) < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"capture_end_ns\": %lld,\n", (long long)stats.capture_end_ns) < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"consistency\": {\n") < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "    \"level\": \"NON_ATOMIC\"\n") < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  },\n") < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "  \"modules\": []\n") < 0) meta_write_fail = 1;
            if (fprintf(f_meta, "}\n") < 0) meta_write_fail = 1;

            if (fflush(f_meta) != 0) meta_write_fail = 1;
            if (fsync(meta_tmp_fd) != 0 && errno != EINVAL && errno != ENOTSUP && errno != EOPNOTSUPP && errno != ENOSYS) meta_write_fail = 1;
            int fr_err = (ferror(f_meta) != 0);
            int cl_err = (fclose(f_meta) != 0);
            if (meta_write_fail || fr_err || cl_err) {
                meta_err = 1;
                unlinkat(dir_fd, meta_bname, 0);
            } else {
                if (renameat(dir_fd, meta_bname, dir_fd, "metadata.json") != 0) {
                    meta_err = 1;
                    unlinkat(dir_fd, meta_bname, 0);
                } else {
                    /* Final commit marker durability: fsync parent directory */
                    if (fsync(dir_fd) != 0 && errno != EINVAL && errno != ENOTSUP && errno != EOPNOTSUPP && errno != ENOSYS) {
                        if (cfg->verbose) {
                            fprintf(stderr, "[debug] fsync on output directory '%s' failed: %s\n", out_dir, strerror(errno));
                        }
                        meta_err = 1;
                        /* Invalidate metadata.json so readers fail closed */
                        if (unlinkat(dir_fd, "metadata.json", 0) != 0) {
                            if (cfg->verbose) {
                                fprintf(stderr, "[debug] Failed to unlink metadata.json after fsync failure: %s; attempting emergency invalidation\n", strerror(errno));
                            }
                            int em_fd = openat(dir_fd, "metadata.json", O_WRONLY | O_TRUNC | O_CLOEXEC);
                            if (em_fd >= 0) {
                                const char *em_json = "{\n  \"committed\": false,\n  \"status\": \"UNCERTAIN_DURABILITY\"\n}\n";
                                ssize_t w_res = write(em_fd, em_json, strlen(em_json));
                                (void)w_res;
                                (void)fsync(em_fd);
                                close(em_fd);
                            }
                        }
                    }
                }
            }
        }
    }

    if (meta_err) {
        snprintf(stats.status, sizeof(stats.status), "FAILED");
        if (mem_fd >= 0) close(mem_fd);
        if (dir_fd >= 0) close(dir_fd);
        if (lock_fd >= 0) close(lock_fd);
        free(buf);
        free(regions);
        if (stats_out) *stats_out = stats;
        return -1;
    }

    if (mem_fd >= 0) close(mem_fd);
    if (dir_fd >= 0) close(dir_fd);
    if (lock_fd >= 0) close(lock_fd);
    free(buf);
    free(regions);

    if (stats_out) {
        *stats_out = stats;
    }
    return 0;
}

int collector_read_slices(pid_t pid, int backend, const char *slices_spec, void *out_file) {
    FILE *out = out_file ? (FILE *)out_file : stdout;
    if (pid <= 0 || !slices_spec || !slices_spec[0]) {
        fprintf(out, "{\"success\":false,\"error\":\"INVALID_ARGS\",\"pid\":%d}\n", (int)pid);
        fflush(out);
        return -1;
    }

    uint64_t st_before = 0;
    if (collector_get_process_starttime(pid, &st_before) < 0) {
        if (errno == EPERM || errno == EACCES) {
            fprintf(out, "{\"success\":false,\"error\":\"PERMISSION_DENIED\",\"pid\":%d}\n", (int)pid);
        } else {
            fprintf(out, "{\"success\":false,\"error\":\"TARGET_TERMINATED\",\"pid\":%d}\n", (int)pid);
        }
        fflush(out);
        return -1;
    }

    char mem_path[128];
    snprintf(mem_path, sizeof(mem_path), "/proc/%d/mem", (int)pid);
    int mem_fd = open(mem_path, O_RDONLY);

    int64_t t_start = get_time_ns();
    const char *backend_name = (backend == BACKEND_PROC_MEM) ? "pread" : "process_vm_readv";

    fprintf(out, "{\"success\":true,\"pid\":%d,\"backend\":\"%s\",\"slices\":[", (int)pid, backend_name);

    char *spec_copy = strdup(slices_spec);
    if (!spec_copy) {
        if (mem_fd >= 0) close(mem_fd);
        fprintf(out, "]}\n");
        fflush(out);
        return -1;
    }

    int slice_idx = 0;
    char *saveptr = NULL;
    char *token = strtok_r(spec_copy, ",", &saveptr);
    while (token != NULL) {
        while (*token == ' ' || *token == '\t') token++;
        char *colon = strchr(token, ':');
        if (colon) {
            *colon = '\0';
            const char *addr_str = token;
            const char *size_str = colon + 1;
            uint64_t addr = strtoull(addr_str, NULL, 0);
            size_t sz = (size_t)strtoull(size_str, NULL, 0);
            if (sz > 65536) sz = 65536;

            unsigned char *buf = (sz > 0) ? (unsigned char *)malloc(sz) : NULL;
            size_t nread = 0;
            int rc = -1;
            if (sz == 0) {
                rc = 0;
            } else if (buf) {
                rc = collector_read_region(pid, mem_fd, backend, addr, sz, buf, &nread);
            }

            const char *status = "UNAVAILABLE";
            if (rc == 0 && nread == sz) {
                status = "OBSERVED";
            } else if (rc == 0 && nread > 0) {
                status = "PARTIAL";
            } else {
                uint64_t st_check = 0;
                if (collector_get_process_starttime(pid, &st_check) < 0) {
                    status = "TARGET_TERMINATED";
                } else if (errno == EPERM || errno == EACCES) {
                    status = "PERMISSION_DENIED";
                }
            }

            fprintf(out, "%s{\"address\":\"0x%llx\",\"size\":%zu,\"bytes_read\":%zu,\"status\":\"%s\",\"hex\":\"",
                    (slice_idx > 0) ? "," : "",
                    (unsigned long long)addr, sz, nread, status);
            for (size_t b = 0; b < nread; b++) {
                fprintf(out, "%02x", buf[b]);
            }
            fprintf(out, "\"}");
            if (buf) free(buf);
            slice_idx++;
        }
        token = strtok_r(NULL, ",", &saveptr);
    }

    free(spec_copy);
    if (mem_fd >= 0) close(mem_fd);

    int64_t t_end = get_time_ns();
    double dur_us = (double)(t_end - t_start) / 1000.0;
    fprintf(out, "],\"duration_us\":%.2f}\n", dur_us);
    fflush(out);
    return 0;
}

/* ---- IMP-011: thread information (THREADS command / --threads) ------------------------------
 * One reply (one JSON line) per page of at most THREADS_PAGE_SIZE threads, ordered by tid.  64-bit
 * counters are printed through unsigned long long (>= 64 bit on every C99 target, incl. 32-bit ARM). */
#define THREADS_PAGE_SIZE 128
#define THREADS_MAX_ENUM 16384
#define THREADS_FILE_BUF 8192

static int read_small_file(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    size_t n = 0;
    for (;;) {
        if (n + 1 >= cap) break;
        ssize_t r = read(fd, buf + n, cap - 1 - n);
        if (r < 0) {
            if (errno == EINTR) continue;
            if (n == 0) { close(fd); return -1; }
            break;
        }
        if (r == 0) break;
        n += (size_t)r;
    }
    close(fd);
    buf[n] = '\0';
    return (int)n;
}

static int cmp_int(const void *a, const void *b) {
    int x = *(const int *)a, y = *(const int *)b;
    return (x > y) - (x < y);
}

/* Value of "key" at the start of a line of /proc status-like text; NULL when absent. */
static const char *proc_line_value(const char *text, const char *key) {
    size_t kl = strlen(key);
    const char *p = text;
    while (p && *p) {
        if (strncmp(p, key, kl) == 0) {
            p += kl;
            while (*p == ' ' || *p == '\t') p++;
            return p;
        }
        p = strchr(p, '\n');
        if (p) p++;
    }
    return NULL;
}

static void print_line_value(FILE *out, const char *v) {
    char raw[128], esc[300];
    size_t n = 0;
    while (v && v[n] && v[n] != '\n' && n + 1 < sizeof(raw)) { raw[n] = v[n]; n++; }
    while (n > 0 && (raw[n - 1] == ' ' || raw[n - 1] == '\t')) n--;
    raw[n] = '\0';
    escape_json_string(raw, esc, sizeof(esc));
    fprintf(out, "\"%s\"", esc);
}

/* Emits one thread object; returns 0, or -1 (nothing printed) when the thread vanished. */
static int emit_thread(FILE *out, pid_t pid, int tid, int first) {
    char path[96];
    char sbuf[THREADS_FILE_BUF];
    snprintf(path, sizeof(path), "/proc/%d/task/%d/stat", (int)pid, tid);
    if (read_small_file(path, sbuf, sizeof(sbuf)) <= 0) return -1;
    char *lp = strchr(sbuf, '(');
    char *rp = strrchr(sbuf, ')');           /* LAST ')': comm may contain spaces and parentheses */
    if (!lp || !rp || rp < lp) return -1;
    char comm_raw[64], comm_esc[160];
    size_t cl = (size_t)(rp - lp - 1);
    if (cl >= sizeof(comm_raw)) cl = sizeof(comm_raw) - 1;
    memcpy(comm_raw, lp + 1, cl);
    comm_raw[cl] = '\0';
    for (size_t i = 0; i < cl; i++) {
        if ((unsigned char)comm_raw[i] < 0x20 || comm_raw[i] == 0x7f) comm_raw[i] = '?';
    }
    escape_json_string(comm_raw, comm_esc, sizeof(comm_esc));

    /* fields after the comm: tok[0]=state ... tok[11]=utime tok[12]=stime tok[25]=startstack
     * tok[26]=kstkesp tok[36]=processor tok[37]=rt_priority tok[38]=policy */
    char *tok[40];
    int nt = 0;
    char *q = rp + 1;
    while (*q && nt < 40) {
        while (*q == ' ' || *q == '\n') q++;
        if (!*q) break;
        tok[nt++] = q;
        while (*q && *q != ' ' && *q != '\n') q++;
        if (*q) *q++ = '\0';
    }
    if (nt < 13) return -1;
    unsigned long long utime = strtoull(tok[11], NULL, 10);
    unsigned long long stime = strtoull(tok[12], NULL, 10);
    char state[2] = { tok[0][0], '\0' };

    fprintf(out, "%s{\"tid\":%d,\"comm\":\"%s\",\"state\":\"%s\",\"utime\":%llu,\"stime\":%llu",
            first ? "" : ",", tid, comm_esc, state, utime, stime);
    if (nt >= 27)
        fprintf(out, ",\"startstack\":%llu,\"kstkesp\":%llu", strtoull(tok[25], NULL, 10), strtoull(tok[26], NULL, 10));
    if (nt >= 37) fprintf(out, ",\"cpu\":%lld", strtoll(tok[36], NULL, 10));
    if (nt >= 39)
        fprintf(out, ",\"rt_prio\":%llu,\"policy\":%llu", strtoull(tok[37], NULL, 10), strtoull(tok[38], NULL, 10));

    snprintf(path, sizeof(path), "/proc/%d/task/%d/status", (int)pid, tid);
    if (read_small_file(path, sbuf, sizeof(sbuf)) > 0) {
        const char *v;
        if ((v = proc_line_value(sbuf, "voluntary_ctxt_switches:")) != NULL)
            fprintf(out, ",\"vol\":%llu", strtoull(v, NULL, 10));
        if ((v = proc_line_value(sbuf, "nonvoluntary_ctxt_switches:")) != NULL)
            fprintf(out, ",\"invol\":%llu", strtoull(v, NULL, 10));
        if ((v = proc_line_value(sbuf, "Cpus_allowed_list:")) != NULL) {
            fprintf(out, ",\"cpus_allowed\":");
            print_line_value(out, v);
        }
        if ((v = proc_line_value(sbuf, "Mems_allowed_list:")) != NULL) {
            fprintf(out, ",\"mems_allowed\":");
            print_line_value(out, v);
        }
    }

    snprintf(path, sizeof(path), "/proc/%d/task/%d/syscall", (int)pid, tid);
    if (read_small_file(path, sbuf, sizeof(sbuf)) > 0) {
        char raw[200], esc[420];
        size_t n = 0;
        for (const char *c = sbuf; *c && *c != '\n' && n + 1 < sizeof(raw); c++) raw[n++] = *c;
        raw[n] = '\0';
        escape_json_string(raw, esc, sizeof(esc));
        fprintf(out, ",\"syscall\":\"%s\"", esc);
    }

    snprintf(path, sizeof(path), "/proc/%d/task/%d/io", (int)pid, tid);
    if (read_small_file(path, sbuf, sizeof(sbuf)) > 0) {    /* unreadable without privileges: omitted */
        const char *r = proc_line_value(sbuf, "syscr:");
        const char *w = proc_line_value(sbuf, "syscw:");
        if (r && w)
            fprintf(out, ",\"io\":{\"syscr\":%llu,\"syscw\":%llu}", strtoull(r, NULL, 10), strtoull(w, NULL, 10));
    }

    snprintf(path, sizeof(path), "/proc/%d/task/%d/schedstat", (int)pid, tid);
    if (read_small_file(path, sbuf, sizeof(sbuf)) > 0) {    /* needs CONFIG_SCHED_INFO: omitted otherwise */
        unsigned long long run_ns = 0, wait_ns = 0, slices = 0;
        if (sscanf(sbuf, "%llu %llu %llu", &run_ns, &wait_ns, &slices) == 3)
            fprintf(out, ",\"sched\":{\"run_ns\":%llu,\"wait_ns\":%llu,\"slices\":%llu}", run_ns, wait_ns, slices);
    }
    fputc('}', out);
    return 0;
}

/* THREADS <pid> [after_tid]: one page (threads with tid > after_tid, at most THREADS_PAGE_SIZE). */
int collector_read_threads(pid_t pid, long after_tid, void *out_file) {
    FILE *out = out_file ? (FILE *)out_file : stdout;
    if (pid <= 0) {
        fprintf(out, "{\"success\":false,\"error\":\"INVALID_ARGS\",\"pid\":%d}\n", (int)pid);
        fflush(out);
        return -1;
    }
    int64_t t_start = get_time_ns();
    char dpath[64];
    snprintf(dpath, sizeof(dpath), "/proc/%d/task", (int)pid);
    DIR *d = opendir(dpath);
    if (!d) {
        const char *e = (errno == EPERM || errno == EACCES) ? "PERMISSION_DENIED" : "TARGET_TERMINATED";
        fprintf(out, "{\"success\":false,\"error\":\"%s\",\"pid\":%d}\n", e, (int)pid);
        fflush(out);
        return -1;
    }
    int *tids = (int *)malloc(sizeof(int) * THREADS_MAX_ENUM);
    if (!tids) {
        closedir(d);
        fprintf(out, "{\"success\":false,\"error\":\"OUT_OF_MEMORY\",\"pid\":%d}\n", (int)pid);
        fflush(out);
        return -1;
    }
    int ntids = 0, truncated = 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        char *endp = NULL;
        long v = strtol(de->d_name, &endp, 10);
        if (endp == de->d_name || *endp != '\0' || v <= 0 || v > 2147483647L) continue;
        if (ntids >= THREADS_MAX_ENUM) { truncated = 1; break; }
        tids[ntids++] = (int)v;
    }
    closedir(d);
    qsort(tids, (size_t)ntids, sizeof(int), cmp_int);

    fprintf(out, "{\"success\":true,\"pid\":%d,\"clk_tck\":%ld,\"threads\":[", (int)pid, (long)sysconf(_SC_CLK_TCK));
    int emitted = 0, more = 0;
    long last_tid = after_tid;
    for (int i = 0; i < ntids; i++) {
        if ((long)tids[i] <= after_tid) continue;
        if (emitted >= THREADS_PAGE_SIZE) { more = 1; break; }
        last_tid = tids[i];                     /* a vanished thread is skipped, never fatal */
        if (emit_thread(out, pid, tids[i], emitted == 0) == 0) emitted++;
    }
    free(tids);
    int64_t t_end = get_time_ns();
    fprintf(out, "],\"count\":%d,\"more\":%s,\"next_after_tid\":%ld,\"truncated\":%s,\"duration_us\":%.2f}\n",
            emitted, more ? "true" : "false", more ? last_tid : 0L, truncated ? "true" : "false",
            (double)(t_end - t_start) / 1000.0);
    fflush(out);
    return 0;
}

/* ---- IMP-020: collector self-cost and one-exchange target load snapshot ---------------------- */

/* Reads a whole (small) procfs file into buf; returns bytes read (0 on failure). */
static size_t slurp_small(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) { buf[0] = '\0'; return 0; }
    size_t n = 0;
    ssize_t r;
    while (n + 1 < cap && (r = read(fd, buf + n, cap - 1 - n)) > 0) n += (size_t)r;
    close(fd);
    buf[n] = '\0';
    return n;
}

/* Value of the "key:" line that starts a line of a status-like text (0 when absent). */
static unsigned long long status_field_u64(const char *text, const char *key) {
    size_t klen = strlen(key);
    const char *q = text;
    while (q && *q) {
        if (strncmp(q, key, klen) == 0) return strtoull(q + klen, NULL, 10);
        q = strchr(q, '\n');
        if (q) q++;
    }
    return 0;
}

/* The collector's own resource use: getrusage(RUSAGE_SELF).  CPU in microseconds, peak RSS in KiB
 * (the Linux ru_maxrss unit). */
static void print_self_rusage(FILE *out) {
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) != 0) {
        fprintf(out, "\"collector\":null");
        return;
    }
    fprintf(out,
            "\"collector\":{\"pid\":%ld,\"cpu_user_us\":%lld,\"cpu_sys_us\":%lld,\"max_rss_kb\":%lld,"
            "\"minflt\":%lld,\"majflt\":%lld,\"nvcsw\":%lld,\"nivcsw\":%lld}",
            (long)getpid(),
            (long long)ru.ru_utime.tv_sec * 1000000LL + (long long)ru.ru_utime.tv_usec,
            (long long)ru.ru_stime.tv_sec * 1000000LL + (long long)ru.ru_stime.tv_usec,
            (long long)ru.ru_maxrss, (long long)ru.ru_minflt, (long long)ru.ru_majflt,
            (long long)ru.ru_nvcsw, (long long)ru.ru_nivcsw);
}

int collector_report_stats(void *out_file) {
    FILE *out = out_file ? (FILE *)out_file : stdout;
    fprintf(out, "{\"success\":true,");
    print_self_rusage(out);
    fprintf(out, "}\n");
    fflush(out);
    return 0;
}

/* IMPACT <pid>: everything the host needs to bracket a collection window, in ONE reply line:
 * the target's /proc/PID/stat (raw), context switches and schedstat summed over all its threads,
 * /proc/loadavg, the aggregate "cpu" line of /proc/stat, and the collector's own rusage. */
int collector_report_impact(pid_t pid, void *out_file) {
    FILE *out = out_file ? (FILE *)out_file : stdout;
    char path[96], raw[4096], esc[8192];

    snprintf(path, sizeof(path), "/proc/%ld/stat", (long)pid);
    if (slurp_small(path, raw, sizeof(raw)) == 0) {
        fprintf(out, "{\"success\":false,\"error\":\"TARGET_TERMINATED\"}\n");
        fflush(out);
        return -1;
    }
    escape_json_string(raw, esc, sizeof(esc));
    fprintf(out, "{\"success\":true,\"pid\":%ld,\"clk_tck\":%ld,\"stat\":\"%s\"", (long)pid, sysconf(_SC_CLK_TCK), esc);

    unsigned long long vol = 0, invol = 0, run_ns = 0, wait_ns = 0, slices = 0;
    int have_sched = 0, threads = 0;
    snprintf(path, sizeof(path), "/proc/%ld/task", (long)pid);
    DIR *d = opendir(path);
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            char sub[320];
            if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
            threads++;
            snprintf(sub, sizeof(sub), "/proc/%ld/task/%s/status", (long)pid, de->d_name);
            if (slurp_small(sub, raw, sizeof(raw)) > 0) {
                vol += status_field_u64(raw, "voluntary_ctxt_switches:");
                invol += status_field_u64(raw, "nonvoluntary_ctxt_switches:");
            }
            snprintf(sub, sizeof(sub), "/proc/%ld/task/%s/schedstat", (long)pid, de->d_name);
            if (slurp_small(sub, raw, sizeof(raw)) > 0) {
                unsigned long long a = 0, b = 0, c = 0;
                if (sscanf(raw, "%llu %llu %llu", &a, &b, &c) == 3) {
                    run_ns += a; wait_ns += b; slices += c; have_sched = 1;
                }
            }
        }
        closedir(d);
    }
    fprintf(out, ",\"threads\":%d,\"vol\":%llu,\"invol\":%llu", threads, vol, invol);
    if (have_sched) {
        fprintf(out, ",\"sched\":{\"run_ns\":%llu,\"wait_ns\":%llu,\"slices\":%llu}", run_ns, wait_ns, slices);
    }
    if (slurp_small("/proc/loadavg", raw, sizeof(raw)) > 0) {
        escape_json_string(raw, esc, sizeof(esc));
        fprintf(out, ",\"loadavg\":\"%s\"", esc);
    }
    if (slurp_small("/proc/stat", raw, sizeof(raw)) > 0) {
        char *nl = strchr(raw, '\n');
        if (nl) *nl = '\0';
        escape_json_string(raw, esc, sizeof(esc));
        fprintf(out, ",\"cpu_line\":\"%s\"", esc);
    }
    fprintf(out, ",");
    print_self_rusage(out);
    fprintf(out, "}\n");
    fflush(out);
    return 0;
}


/* ---- IMP-022: identity probe and whitelisted /proc text files in ONE exchange ------------------
 * IDENT <pid> [HDR]: what the host needs to pin / re-verify a target's identity: raw /proc/PID/stat,
 * the exe link, a fingerprint of the exe file (ino:size:mtime), boot_id, uname machine and (HDR) the
 * first 64 KiB of the executable as hex.  PROCFILE <pid> <name>: the text of /proc/PID/<name> for a
 * fixed whitelist (maps, status, stat, limits, comm), JSON-escaped, at most PROCFILE_MAX bytes. */
#define PROCFILE_MAX (16u * 1024u * 1024u)
#define IDENT_HDR_BYTES 65536

static void put_json_escaped(FILE *out, const char *buf, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)buf[i];
        if (c == '"' || c == '\\') { fputc('\\', out); fputc(c, out); }
        else if (c == '\n') fputs("\\n", out);
        else if (c == '\t') fputs("\\t", out);
        else if (c < 0x20) fprintf(out, "\\u%04x", c);
        else fputc(c, out);
    }
}

int collector_report_ident(pid_t pid, int with_header, void *out_file) {
    FILE *out = out_file ? (FILE *)out_file : stdout;
    char path[96], raw[4096], link[4096];
    snprintf(path, sizeof(path), "/proc/%ld/stat", (long)pid);
    if (slurp_small(path, raw, sizeof(raw)) == 0) {
        fprintf(out, "{\"success\":false,\"error\":\"TARGET_TERMINATED\"}\n");
        fflush(out);
        return -1;
    }
    fprintf(out, "{\"success\":true,\"pid\":%ld,\"stat\":\"", (long)pid);
    put_json_escaped(out, raw, strlen(raw));
    fputc('"', out);
    snprintf(path, sizeof(path), "/proc/%ld/exe", (long)pid);
    ssize_t ln = readlink(path, link, sizeof(link) - 1);
    if (ln < 0) ln = 0;
    link[ln] = '\0';
    fputs(",\"exe\":\"", out);
    put_json_escaped(out, link, (size_t)ln);
    fputc('"', out);
    struct stat st;
    if (stat(path, &st) == 0) {
        fprintf(out, ",\"exe_fp\":\"%llu:%llu:%lld\"", (unsigned long long)st.st_ino,
                (unsigned long long)st.st_size, (long long)st.st_mtime);
    }
    collector_emit_elf_identity_json(out, path);
    if (slurp_small("/proc/sys/kernel/random/boot_id", raw, sizeof(raw)) > 0) {
        size_t n = strlen(raw);
        while (n > 0 && (raw[n - 1] == '\n' || raw[n - 1] == '\r')) raw[--n] = '\0';
        fputs(",\"boot_id\":\"", out);
        put_json_escaped(out, raw, n);
        fputc('"', out);
    }
    struct utsname un;
    if (uname(&un) == 0) {
        fputs(",\"machine\":\"", out);
        put_json_escaped(out, un.machine, strlen(un.machine));
        fputc('"', out);
    }
    if (with_header) {
        int fd = open(path, O_RDONLY);
        fputs(",\"hdr_hex\":\"", out);
        if (fd >= 0) {
            unsigned char buf[4096];
            size_t total = 0;
            while (total < IDENT_HDR_BYTES) {
                size_t want = sizeof(buf);
                if (IDENT_HDR_BYTES - total < want) want = IDENT_HDR_BYTES - total;
                ssize_t r = read(fd, buf, want);
                if (r <= 0) break;
                for (ssize_t i = 0; i < r; i++) fprintf(out, "%02x", buf[i]);
                total += (size_t)r;
            }
            close(fd);
        }
        fputc('"', out);
    }
    fputs("}\n", out);
    fflush(out);
    return 0;
}

static char *slurp_dynamic_file(const char *path, size_t *out_len, int *out_trunc) {
    if (out_len) *out_len = 0;
    if (out_trunc) *out_trunc = 0;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    size_t cap = 65536, n = 0;
    char *buf = (char *)malloc(cap);
    if (!buf) { close(fd); errno = ENOMEM; return NULL; }
    int truncated = 0;
    for (;;) {
        if (n + 4096 > cap) {
            if (cap >= PROCFILE_MAX) { truncated = 1; break; }
            char *nb = (char *)realloc(buf, cap * 2);
            if (!nb) { truncated = 1; break; }
            buf = nb; cap *= 2;
        }
        ssize_t r = read(fd, buf + n, cap - n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        n += (size_t)r;
    }
    close(fd);
    if (out_len) *out_len = n;
    if (out_trunc) *out_trunc = truncated;
    return buf;
}

int collector_report_procfile(pid_t pid, const char *name, void *out_file) {
    FILE *out = out_file ? (FILE *)out_file : stdout;
    static const char *const allowed[] = {"maps", "status", "stat", "limits", "comm", "osrelease", "threads-max", NULL};
    int ok = 0;
    for (int i = 0; allowed[i]; i++) if (strcmp(allowed[i], name) == 0) ok = 1;
    if (!ok) {
        fprintf(out, "{\"success\":false,\"error\":\"INVALID_ARGS\"}\n");
        fflush(out);
        return -1;
    }
    char path[96];
    if (strcmp(name, "osrelease") == 0) {
        snprintf(path, sizeof(path), "/proc/sys/kernel/osrelease");
    } else if (strcmp(name, "threads-max") == 0) {
        snprintf(path, sizeof(path), "/proc/sys/kernel/threads-max");
    } else {
        snprintf(path, sizeof(path), "/proc/%ld/%s", (long)pid, name);
    }
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        fprintf(out, "{\"success\":false,\"error\":\"%s\"}\n", errno == ENOENT || errno == ESRCH ? "TARGET_TERMINATED" : "UNREADABLE");
        fflush(out);
        return -1;
    }
    size_t cap = 65536, n = 0;
    char *buf = (char *)malloc(cap);
    if (!buf) { close(fd); fprintf(out, "{\"success\":false,\"error\":\"NO_MEMORY\"}\n"); fflush(out); return -1; }
    int truncated = 0;
    for (;;) {
        if (n + 4096 > cap) {
            if (cap >= PROCFILE_MAX) { truncated = 1; break; }
            char *nb = (char *)realloc(buf, cap * 2);
            if (!nb) { truncated = 1; break; }
            buf = nb; cap *= 2;
        }
        ssize_t r = read(fd, buf + n, cap - n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        n += (size_t)r;
    }
    close(fd);
    fprintf(out, "{\"success\":true,\"pid\":%ld,\"name\":\"%s\",\"truncated\":%s,\"text\":\"", (long)pid, name, truncated ? "true" : "false");
    put_json_escaped(out, buf, n);
    fputs("\"}\n", out);
    fflush(out);
    free(buf);
    return 0;
}

int collector_report_fds(pid_t pid, void *out_file) {
    FILE *out = out_file ? (FILE *)out_file : stdout;
    char dpath[64];
    snprintf(dpath, sizeof(dpath), "/proc/%ld/fd", (long)pid);
    DIR *d = opendir(dpath);
    if (!d) {
        fprintf(out, "{\"success\":false,\"error\":\"%s\"}\n",
                (errno == ENOENT || errno == ESRCH) ? "TARGET_TERMINATED" : "UNREADABLE");
        fflush(out);
        return -1;
    }
    fprintf(out, "{\"success\":true,\"pid\":%ld,\"targets\":[", (long)pid);
    struct dirent *de;
    int total = 0, emitted = 0;
    char lpath[320], link[1024];
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        total++;
        if (emitted < 2048) {
            snprintf(lpath, sizeof(lpath), "/proc/%ld/fd/%s", (long)pid, de->d_name);
            ssize_t ln = readlink(lpath, link, sizeof(link) - 1);
            if (ln < 0) ln = 0;
            link[ln] = '\0';
            if (emitted > 0) fputc(',', out);
            fputc('"', out);
            put_json_escaped(out, link, (size_t)ln);
            fputc('"', out);
            emitted++;
        }
    }
    closedir(d);
    fprintf(out, "],\"count\":%d}\n", total);
    fflush(out);
    return 0;
}

int collector_report_snapshot(pid_t pid, void *out_file) {
    FILE *out = out_file ? (FILE *)out_file : stdout;
    char path[96], raw[4096], link[4096];
    snprintf(path, sizeof(path), "/proc/%ld/stat", (long)pid);
    if (slurp_small(path, raw, sizeof(raw)) == 0) {
        fprintf(out, "{\"success\":false,\"error\":\"TARGET_TERMINATED\"}\n");
        fflush(out);
        return -1;
    }
    fprintf(out, "{\"success\":true,\"pid\":%ld,\"stat\":\"", (long)pid);
    put_json_escaped(out, raw, strlen(raw));
    fputc('"', out);

    snprintf(path, sizeof(path), "/proc/%ld/exe", (long)pid);
    ssize_t ln = readlink(path, link, sizeof(link) - 1);
    if (ln < 0) ln = 0;
    link[ln] = '\0';
    fputs(",\"exe\":\"", out);
    put_json_escaped(out, link, (size_t)ln);
    fputc('"', out);
    struct stat st;
    if (stat(path, &st) == 0) {
        fprintf(out, ",\"exe_fp\":\"%llu:%llu:%lld\"", (unsigned long long)st.st_ino,
                (unsigned long long)st.st_size, (long long)st.st_mtime);
    }
    collector_emit_elf_identity_json(out, path);
    if (slurp_small("/proc/sys/kernel/random/boot_id", raw, sizeof(raw)) > 0) {
        size_t n = strlen(raw);
        while (n > 0 && (raw[n - 1] == '\n' || raw[n - 1] == '\r')) raw[--n] = '\0';
        fputs(",\"boot_id\":\"", out);
        put_json_escaped(out, raw, n);
        fputc('"', out);
    }
    struct utsname un;
    if (uname(&un) == 0) {
        fputs(",\"machine\":\"", out);
        put_json_escaped(out, un.machine, strlen(un.machine));
        fputc('"', out);
    }
    if (slurp_small("/proc/sys/kernel/osrelease", raw, sizeof(raw)) > 0) {
        size_t n = strlen(raw);
        while (n > 0 && (raw[n - 1] == '\n' || raw[n - 1] == '\r')) raw[--n] = '\0';
        fputs(",\"osrelease\":\"", out);
        put_json_escaped(out, raw, n);
        fputc('"', out);
    }
    if (slurp_small("/proc/sys/kernel/threads-max", raw, sizeof(raw)) > 0) {
        size_t n = strlen(raw);
        while (n > 0 && (raw[n - 1] == '\n' || raw[n - 1] == '\r')) raw[--n] = '\0';
        fputs(",\"threads_max\":\"", out);
        put_json_escaped(out, raw, n);
        fputc('"', out);
    }
    static const char *const pfiles[] = {"comm", "status", "limits", "maps", NULL};
    for (int i = 0; pfiles[i]; i++) {
        snprintf(path, sizeof(path), "/proc/%ld/%s", (long)pid, pfiles[i]);
        size_t plen = 0;
        int ptrunc = 0;
        char *pbuf = slurp_dynamic_file(path, &plen, &ptrunc);
        if (pbuf) {
            fprintf(out, ",\"%s\":\"", pfiles[i]);
            put_json_escaped(out, pbuf, plen);
            fputc('"', out);
            free(pbuf);
        }
    }
    /* Threads (first page) */
    snprintf(path, sizeof(path), "/proc/%d/task", (int)pid);
    DIR *td = opendir(path);
    if (td) {
        int *tids = (int *)malloc(sizeof(int) * THREADS_MAX_ENUM);
        if (tids) {
            int ntids = 0, truncated = 0;
            struct dirent *de;
            while ((de = readdir(td)) != NULL) {
                char *endp = NULL;
                long v = strtol(de->d_name, &endp, 10);
                if (endp == de->d_name || *endp != '\0' || v <= 0 || v > 2147483647L) continue;
                if (ntids >= THREADS_MAX_ENUM) { truncated = 1; break; }
                tids[ntids++] = (int)v;
            }
            qsort(tids, (size_t)ntids, sizeof(int), cmp_int);
            fputs(",\"threads\":[", out);
            int emitted = 0, more = 0;
            long last_tid = 0;
            for (int i = 0; i < ntids; i++) {
                if (emitted >= THREADS_PAGE_SIZE) { more = 1; break; }
                last_tid = tids[i];
                if (emit_thread(out, pid, tids[i], emitted == 0) == 0) emitted++;
            }
            free(tids);
            fprintf(out, "],\"threads_count\":%d,\"threads_more\":%s,\"threads_next_after_tid\":%ld,\"threads_truncated\":%s",
                    emitted, more ? "true" : "false", more ? last_tid : 0L, truncated ? "true" : "false");
        }
        closedir(td);
    }
    /* FDs */
    snprintf(path, sizeof(path), "/proc/%ld/fd", (long)pid);
    DIR *fd_dir = opendir(path);
    if (fd_dir) {
        fputs(",\"fd_targets\":[", out);
        struct dirent *de;
        int total_fds = 0, emitted_fds = 0;
        char lpath[320];
        while ((de = readdir(fd_dir)) != NULL) {
            if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
            total_fds++;
            if (emitted_fds < 2048) {
                snprintf(lpath, sizeof(lpath), "/proc/%ld/fd/%s", (long)pid, de->d_name);
                ssize_t fln = readlink(lpath, link, sizeof(link) - 1);
                if (fln < 0) fln = 0;
                link[fln] = '\0';
                if (emitted_fds > 0) fputc(',', out);
                fputc('"', out);
                put_json_escaped(out, link, (size_t)fln);
                fputc('"', out);
                emitted_fds++;
            }
        }
        closedir(fd_dir);
        fprintf(out, "],\"fd_count\":%d", total_fds);
    }
    fputs("}\n", out);
    fflush(out);
    return 0;
}

int collector_daemon_loop(int backend, void *in_file, void *out_file) {
    FILE *in = in_file ? (FILE *)in_file : stdin;
    FILE *out = out_file ? (FILE *)out_file : stdout;
    char line[8192];

    while (!g_collector_interrupted && fgets(line, sizeof(line), in)) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\0') continue;

        if (strncmp(p, "QUIT", 4) == 0 || strncmp(p, "EXIT", 4) == 0) {
            fprintf(out, "{\"success\":true,\"status\":\"BYE\"}\n");
            fflush(out);
            break;
        }
        if (strncmp(p, "STATS", 5) == 0) {
            collector_report_stats(out);
            continue;
        }
        if (strncmp(p, "IMPACT ", 7) == 0) {
            char *rest = p + 7;
            while (*rest == ' ') rest++;
            char *endp = NULL;
            errno = 0;
            long p_val = strtol(rest, &endp, 10);
            if (errno != 0 || endp == rest || *endp != '\0' || p_val <= 0 || p_val > 4194304L) {
                fprintf(out, "{\"success\":false,\"error\":\"INVALID_PID\"}\n");
                fflush(out);
                continue;
            }
            collector_report_impact((pid_t)p_val, out);
            continue;
        }
        if (strncmp(p, "IDENT ", 6) == 0) {
            char *rest = p + 6;
            while (*rest == ' ') rest++;
            int with_hdr = 0;
            char *space = strchr(rest, ' ');
            if (space) {
                *space = '\0';
                char *opt = space + 1;
                while (*opt == ' ') opt++;
                with_hdr = (strcmp(opt, "HDR") == 0);
            }
            char *endp = NULL;
            errno = 0;
            long p_val = strtol(rest, &endp, 10);
            if (errno != 0 || endp == rest || *endp != '\0' || p_val <= 0 || p_val > 4194304L) {
                fprintf(out, "{\"success\":false,\"error\":\"INVALID_PID\"}\n");
                fflush(out);
                continue;
            }
            collector_report_ident((pid_t)p_val, with_hdr, out);
            continue;
        }
        if (strncmp(p, "PROCFILE ", 9) == 0) {
            char *rest = p + 9;
            while (*rest == ' ') rest++;
            char *space = strchr(rest, ' ');
            if (!space) {
                fprintf(out, "{\"success\":false,\"error\":\"INVALID_ARGS\"}\n");
                fflush(out);
                continue;
            }
            *space = '\0';
            char *name = space + 1;
            while (*name == ' ') name++;
            char *endp = NULL;
            errno = 0;
            long p_val = strtol(rest, &endp, 10);
            if (errno != 0 || endp == rest || *endp != '\0' || p_val <= 0 || p_val > 4194304L) {
                fprintf(out, "{\"success\":false,\"error\":\"INVALID_PID\"}\n");
                fflush(out);
                continue;
            }
            collector_report_procfile((pid_t)p_val, name, out);
            continue;
        }
        if (strncmp(p, "PING", 4) == 0) {
            fprintf(out, "{\"success\":true,\"status\":\"PONG\"}\n");
            fflush(out);
            continue;
        }
        if (strncmp(p, "READ ", 5) == 0) {
            char *rest = p + 5;
            while (*rest == ' ') rest++;
            char *space = strchr(rest, ' ');
            if (!space) {
                fprintf(out, "{\"success\":false,\"error\":\"MISSING_SLICES_SPEC\"}\n");
                fflush(out);
                continue;
            }
            *space = '\0';
            char *endp = NULL;
            errno = 0;
            long p_val = strtol(rest, &endp, 10);
            if (errno != 0 || endp == rest || *endp != '\0' || p_val <= 0 || p_val > 4194304L) {
                fprintf(out, "{\"success\":false,\"error\":\"INVALID_PID\"}\n");
                fflush(out);
                continue;
            }
            pid_t pid = (pid_t)p_val;
            char *spec = space + 1;
            while (*spec == ' ') spec++;
            collector_read_slices(pid, backend, spec, out);
            continue;
        }
        if (strncmp(p, "THREADS ", 8) == 0) {
            char *rest = p + 8;
            while (*rest == ' ') rest++;
            char *space = strchr(rest, ' ');
            long after_tid = 0;
            if (space) {
                *space = '\0';
                char *astr = space + 1;
                char *aend = NULL;
                while (*astr == ' ') astr++;
                errno = 0;
                after_tid = strtol(astr, &aend, 10);
                if (errno != 0 || aend == astr || *aend != '\0' || after_tid < 0) {
                    fprintf(out, "{\"success\":false,\"error\":\"INVALID_ARGS\"}\n");
                    fflush(out);
                    continue;
                }
            }
            char *endp = NULL;
            errno = 0;
            long p_val = strtol(rest, &endp, 10);
            if (errno != 0 || endp == rest || *endp != '\0' || p_val <= 0 || p_val > 4194304L) {
                fprintf(out, "{\"success\":false,\"error\":\"INVALID_PID\"}\n");
                fflush(out);
                continue;
            }
            collector_read_threads((pid_t)p_val, after_tid, out);
            continue;
        }
        if (strncmp(p, "FDS ", 4) == 0) {
            char *rest = p + 4;
            while (*rest == ' ') rest++;
            char *endp = NULL;
            errno = 0;
            long p_val = strtol(rest, &endp, 10);
            if (errno != 0 || endp == rest || *endp != '\0' || p_val <= 0 || p_val > 4194304L) {
                fprintf(out, "{\"success\":false,\"error\":\"INVALID_PID\"}\n");
                fflush(out);
                continue;
            }
            collector_report_fds((pid_t)p_val, out);
            continue;
        }
        if (strncmp(p, "SNAPSHOT ", 9) == 0) {
            char *rest = p + 9;
            while (*rest == ' ') rest++;
            char *endp = NULL;
            errno = 0;
            long p_val = strtol(rest, &endp, 10);
            if (errno != 0 || endp == rest || *endp != '\0' || p_val <= 0 || p_val > 4194304L) {
                fprintf(out, "{\"success\":false,\"error\":\"INVALID_PID\"}\n");
                fflush(out);
                continue;
            }
            collector_report_snapshot((pid_t)p_val, out);
            continue;
        }
        if (strncmp(p, "TIDALIVE ", 9) == 0) {
            char *rest = p + 9;
            while (*rest == ' ') rest++;
            char *endp = NULL;
            errno = 0;
            long t_val = strtol(rest, &endp, 10);
            if (errno != 0 || endp == rest || *endp != '\0' || t_val <= 0 || t_val > 4194304L) {
                fprintf(out, "{\"success\":false,\"error\":\"INVALID_ARGS\"}\n");
                fflush(out);
                continue;
            }
            char tpath[64];
            struct stat tst;
            snprintf(tpath, sizeof(tpath), "/proc/%ld", t_val);
            int alive = (stat(tpath, &tst) == 0 && S_ISDIR(tst.st_mode));
            fprintf(out, "{\"success\":true,\"tid\":%ld,\"alive\":%s}\n", t_val, alive ? "true" : "false");
            fflush(out);
            continue;
        }
        if (strncmp(p, "STATFILE ", 9) == 0) {
            char *fpath = p + 9;
            while (*fpath == ' ') fpath++;
            struct stat fst;
            if (*fpath && stat(fpath, &fst) == 0 && S_ISREG(fst.st_mode)) {
                fprintf(out, "{\"success\":true,\"size\":%llu,\"mtime\":%lld}\n",
                        (unsigned long long)fst.st_size, (long long)fst.st_mtime);
            } else {
                fprintf(out, "{\"success\":false,\"error\":\"NOT_FOUND\"}\n");
            }
            fflush(out);
            continue;
        }
        fprintf(out, "{\"success\":false,\"error\":\"UNKNOWN_COMMAND\"}\n");
        fflush(out);
    }
    return 0;
}
