#include <stdio.h>
#ifndef DYNAMICSTATE_COLLECTOR_H
#define DYNAMICSTATE_COLLECTOR_H

#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>
#include <signal.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Policy constants */
#define POLICY_ALL_READABLE 0
#define POLICY_HEAP_STACK    1
#define POLICY_WRITABLE      2

/* Snapshot backend */
#define BACKEND_AUTO         0
#define BACKEND_VM_READV     1
#define BACKEND_PROC_MEM     2

typedef struct {
    pid_t pid;
    char output_dir[1024];
    char snapshot_id[64];
    size_t max_total_bytes;
    size_t max_region_bytes;
    int policy;
    int backend;
    int verbose;
    uint32_t timeout_ms;
    int json_output;
    char signing_key[256];
    char signing_key_id[64];
    char session_id[128];
    char key_file[1024];
    int key_fd; /* Inherited FD for signing key; Collector takes ownership and closes on all paths */
} collector_config_t;

typedef struct {
    uint64_t start;
    uint64_t end;
    uint64_t size;
    char perms[8];
    uint64_t offset;
    char device[32];
    uint64_t inode;
    char pathname[512];
    char category[32];
    int readable;
    int writable;
    int executable;
    int is_selected;
} parsed_region_t;

typedef struct {
    int regions_found;
    int regions_requested;
    int regions_captured;
    size_t bytes_requested;
    size_t bytes_captured;
    int partial_reads;
    int failed_reads;
    int timed_out;
    int64_t capture_start_ns;
    int64_t capture_end_ns;
    double duration_us;
    char status[32];          /* "COMPLETE", "PARTIAL", "FAILED", "PROCESS_EXITED", "TIMEOUT", "PERMISSION_DENIED" */
    char backend_used[32];    /* "process_vm_readv", "pread" */
    char arch[65];
    char endianness[16];
    char elf_class[16];
    long page_size;
    int mapping_race_detected;
    int process_exited;
    uint64_t process_starttime;
    char manifest_digest[65];
    char elf_build_id[128];
    int receipt_issued;
    char receipt_id[64];
} collector_stats_t;

extern volatile sig_atomic_t g_collector_interrupted;
void collector_install_signal_handlers(void);
void collector_init_config(collector_config_t *cfg);
int collector_get_exe_path(pid_t pid, char *buf, size_t buf_size);
int collector_get_process_starttime(pid_t pid, uint64_t *starttime_out);
int collector_read_elf_build_id(const char *exe_path, char *build_id_out, size_t max_len);
void collector_emit_elf_identity_json(FILE *out, const char *exe_path);
int collector_parse_maps(pid_t pid, const char *exe_path, parsed_region_t **regions_out, int *count_out);
int collector_compare_maps(const parsed_region_t *before, int count_before, const parsed_region_t *after, int count_after);
void collector_classify_region(parsed_region_t *r, const char *exe_path);
int collector_filter_regions(parsed_region_t *regions, int count, const collector_config_t *cfg, int *selected_count_out);
int collector_read_region(pid_t pid, int mem_fd, int backend, uint64_t start, size_t size, void *buf, size_t *bytes_read);
int collector_run(const collector_config_t *cfg, collector_stats_t *stats_out);
int collector_read_slices(pid_t pid, int backend, const char *slices_spec, void *out_file);
int collector_read_threads(pid_t pid, long after_tid, void *out_file);
int collector_report_stats(void *out_file);
int collector_report_impact(pid_t pid, void *out_file);
int collector_report_ident(pid_t pid, int with_header, void *out_file);
int collector_report_procfile(pid_t pid, const char *name, void *out_file);
int collector_report_fds(pid_t pid, void *out_file);
int collector_report_snapshot(pid_t pid, void *out_file);
int collector_daemon_loop(int backend, void *in_file, void *out_file);

#ifdef __cplusplus
}
#endif

#endif /* DYNAMICSTATE_COLLECTOR_H */
