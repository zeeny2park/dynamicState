#include "collector.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>

static void wr16(unsigned char *p, uint16_t v, int be) {
    if (be) { p[0] = (unsigned char)(v >> 8); p[1] = (unsigned char)v; }
    else    { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); }
}
static void wr32(unsigned char *p, uint32_t v, int be) {
    if (be) { p[0]=(unsigned char)(v>>24); p[1]=(unsigned char)(v>>16); p[2]=(unsigned char)(v>>8); p[3]=(unsigned char)v; }
    else    { p[0]=(unsigned char)v; p[1]=(unsigned char)(v>>8); p[2]=(unsigned char)(v>>16); p[3]=(unsigned char)(v>>24); }
}
static void wr64(unsigned char *p, uint64_t v, int be) {
    if (be) { wr32(p, (uint32_t)(v >> 32), 1); wr32(p + 4, (uint32_t)v, 1); }
    else    { wr32(p, (uint32_t)v, 0); wr32(p + 4, (uint32_t)(v >> 32), 0); }
}

static int run_emit_to_buf(const unsigned char *blob, size_t len, char *out_buf, size_t out_cap) {
    char tmpl[] = "/tmp/ds_elf_selftest_XXXXXX";
    const char *tmpdir = getenv("TMPDIR");
    char path_buf[512];
    int fd = -1;
    if (tmpdir && tmpdir[0] && strlen(tmpdir) < 400) {
        snprintf(path_buf, sizeof(path_buf), "%s/ds_elf_selftest_XXXXXX", tmpdir);
        fd = mkstemp(path_buf);
    } else {
        snprintf(path_buf, sizeof(path_buf), "%s", tmpl);
        fd = mkstemp(path_buf);
    }
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, blob + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd); unlink(path_buf); return -1;
        }
        if (w == 0) { close(fd); unlink(path_buf); return -1; }
        off += (size_t)w;
    }
    close(fd);

    FILE *mem = tmpfile();
    if (!mem) { unlink(path_buf); return -1; }
    fputs("{\"ok\":true", mem);
    collector_emit_elf_identity_json(mem, path_buf);
    fputs("}", mem);
    fflush(mem);
    rewind(mem);
    size_t r = fread(out_buf, 1, out_cap - 1, mem);
    out_buf[r] = '\0';
    fclose(mem);
    unlink(path_buf);
    return 0;
}

static int run_selftest(void) {
    char json[4096];
    unsigned char buf[256];

    /* 1. Valid ELF64-LE with 1 PT_LOAD */
    memset(buf, 0, sizeof(buf));
    memcpy(buf, "\x7f""ELF\x02\x01\x01", 7);
    wr16(buf + 16, 3, 0);   /* ET_DYN */
    wr64(buf + 32, 64, 0);  /* e_phoff */
    wr16(buf + 54, 56, 0);  /* e_phentsize */
    wr16(buf + 56, 1, 0);   /* e_phnum */
    wr32(buf + 64 + 0, 1, 0);    /* PT_LOAD */
    wr32(buf + 64 + 4, 5, 0);    /* PF_R|PF_X */
    wr64(buf + 64 + 8, 0, 0);    /* p_offset */
    wr64(buf + 64 + 16, 0x1000, 0); /* p_vaddr (congruent mod 0x1000) */
    wr64(buf + 64 + 32, 120, 0); /* p_filesz <= file_size(256) */
    wr64(buf + 64 + 40, 128, 0); /* p_memsz >= p_filesz */
    wr64(buf + 64 + 48, 0x1000, 0); /* p_align */
    if (run_emit_to_buf(buf, sizeof(buf), json, sizeof(json)) != 0 ||
        !strstr(json, "\"elf_type\":\"ET_DYN\"") ||
        !strstr(json, "\"pt_loads_total\":1") ||
        !strstr(json, "\"pt_loads_truncated\":false")) {
        fprintf(stderr, "FAIL selftest 1 (valid ELF64-LE): %s\n", json);
        return 1;
    }

    /* 2. Reject p_offset + p_filesz > file_size */
    wr64(buf + 64 + 32, 500, 0);
    wr64(buf + 64 + 40, 500, 0);
    if (run_emit_to_buf(buf, sizeof(buf), json, sizeof(json)) != 0 ||
        strcmp(json, "{\"ok\":true,\"elf_identity_status\":\"INVALID_ELF\"}") != 0) {
        fprintf(stderr, "FAIL selftest 2 (p_offset+p_filesz > file_size): %s\n", json);
        return 1;
    }

    /* 3. Reject p_filesz > p_memsz */
    wr64(buf + 64 + 32, 128, 0);
    wr64(buf + 64 + 40, 64, 0);
    if (run_emit_to_buf(buf, sizeof(buf), json, sizeof(json)) != 0 ||
        strcmp(json, "{\"ok\":true,\"elf_identity_status\":\"INVALID_ELF\"}") != 0) {
        fprintf(stderr, "FAIL selftest 3 (p_filesz > p_memsz): %s\n", json);
        return 1;
    }

    /* 4. Reject non-power-of-2 p_align */
    wr64(buf + 64 + 32, 64, 0);
    wr64(buf + 64 + 40, 64, 0);
    wr64(buf + 64 + 48, 3000, 0);
    if (run_emit_to_buf(buf, sizeof(buf), json, sizeof(json)) != 0 ||
        strcmp(json, "{\"ok\":true,\"elf_identity_status\":\"INVALID_ELF\"}") != 0) {
        fprintf(stderr, "FAIL selftest 4 (non-power-of-2 p_align): %s\n", json);
        return 1;
    }

    /* 5. Reject p_offset % p_align != p_vaddr % p_align */
    wr64(buf + 64 + 8, 16, 0);
    wr64(buf + 64 + 16, 0x1000, 0);
    wr64(buf + 64 + 48, 0x1000, 0);
    if (run_emit_to_buf(buf, sizeof(buf), json, sizeof(json)) != 0 ||
        strcmp(json, "{\"ok\":true,\"elf_identity_status\":\"INVALID_ELF\"}") != 0) {
        fprintf(stderr, "FAIL selftest 5 (alignment mismatch): %s\n", json);
        return 1;
    }

    /* 6. Reject PN_XNUM (e_phnum == 0xFFFF) */
    wr64(buf + 64 + 8, 0, 0);
    wr16(buf + 56, 0xFFFFu, 0);
    if (run_emit_to_buf(buf, sizeof(buf), json, sizeof(json)) != 0 ||
        strcmp(json, "{\"ok\":true,\"elf_identity_status\":\"INVALID_ELF\"}") != 0) {
        fprintf(stderr, "FAIL selftest 6 (PN_XNUM): %s\n", json);
        return 1;
    }

    /* 7. Reject p_vaddr + p_memsz address-space overflow (ELF64) */
    wr16(buf + 56, 1, 0);
    wr64(buf + 64 + 8, 0, 0);
    wr64(buf + 64 + 16, 0xFFFFFFFFFFFFF000ULL, 0);
    wr64(buf + 64 + 32, 64, 0);
    wr64(buf + 64 + 40, 0x2000ULL, 0);
    wr64(buf + 64 + 48, 0x1000ULL, 0);
    if (run_emit_to_buf(buf, sizeof(buf), json, sizeof(json)) != 0 ||
        strcmp(json, "{\"ok\":true,\"elf_identity_status\":\"INVALID_ELF\"}") != 0) {
        fprintf(stderr, "FAIL selftest 7 (p_vaddr+p_memsz overflow): %s\n", json);
        return 1;
    }

    printf("PASS: All native C ELF boundary selftests validated.\n");
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--selftest") == 0) {
        return run_selftest();
    }
    if (argc != 2) {
        fprintf(stderr, "Usage: %s [--selftest | <elf_path>]\n", argv[0]);
        return 2;
    }
    fputs("{\"ok\":true", stdout);
    collector_emit_elf_identity_json(stdout, argv[1]);
    fputs("}\n", stdout);
    return 0;
}
