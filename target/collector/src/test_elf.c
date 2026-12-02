#include "collector.h"
#include <stdio.h>

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <elf_path>\n", argv[0]);
        return 2;
    }
    fputs("{\"ok\":true", stdout);
    collector_emit_elf_identity_json(stdout, argv[1]);
    fputs("}\n", stdout);
    return 0;
}
