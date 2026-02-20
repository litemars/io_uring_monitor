#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>
#include <string.h>
#include <errno.h>
#include <stdint.h>
#include <sys/resource.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <time.h>
#include <syslog.h>
#include <getopt.h>
#include <json-c/json.h>
#include "io_uring_monitor.h"
#include "io_uring_monitor.skel.h"

static volatile sig_atomic_t stop = 0;
static FILE *log_file = NULL;
static int use_syslog = 0;
static int json_output = 0;
static int verbose = 0;

// Configuration
static struct monitor_config {
    int monitor_file_ops;
    int monitor_socket_ops;
    int monitor_setup_only;
    char *allowlist_file;
    char *output_file;
    int daemon_mode;
} cfg = {
    .monitor_file_ops = 0,      // Disabled by default for performance
    .monitor_socket_ops = 0,    // Disabled by default
    .monitor_setup_only = 1,    // Only monitor io_uring_setup by default
    .allowlist_file = NULL,
    .output_file = NULL,
    .daemon_mode = 0,
};

static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args)
{
    if (level == LIBBPF_DEBUG && !verbose) {
        return 0;
    }
    return vfprintf(stderr, format, args);
}

static void sig_handler(int sig)
{
    stop = 1;
}

static const char *event_type_str(enum event_type type)
{
    switch (type) {
        case EVENT_IO_URING_SETUP:
            return "io_uring_setup";
        case EVENT_FILE_OPEN_VIA_URING:
            return "file_open";
        case EVENT_SOCKET_CREATE_VIA_URING:
            return "socket_create";
        case EVENT_FILE_READ_VIA_URING:
            return "file_read";
        case EVENT_FILE_WRITE_VIA_URING:
            return "file_write";
        default:
            return "unknown";
    }
}

static void log_event_json(const struct io_uring_event *event)
{
    json_object *jobj = json_object_new_object();
    json_object *jproc = json_object_new_object();
    json_object *jevent = json_object_new_object();
    
    // Timestamp
    char timestamp[64];
    time_t sec = event->timestamp_ns / 1000000000;
    struct tm tm_buf;
    struct tm *tm_info = localtime_r(&sec, &tm_buf);
    strftime(timestamp, sizeof(timestamp), "%Y-%m-%dT%H:%M:%S", tm_info);
    json_object_object_add(jobj, "timestamp", json_object_new_string(timestamp));
    json_object_object_add(jobj, "timestamp_ns", json_object_new_int64(event->timestamp_ns));
    
    // Process info
    json_object_object_add(jproc, "pid", json_object_new_int(event->pid));
    json_object_object_add(jproc, "tid", json_object_new_int(event->tid));
    json_object_object_add(jproc, "uid", json_object_new_int(event->uid));
    json_object_object_add(jproc, "gid", json_object_new_int(event->gid));
    json_object_object_add(jproc, "comm", json_object_new_string(event->comm));
    json_object_object_add(jproc, "parent_pid", json_object_new_int(event->parent_pid));
    json_object_object_add(jproc, "parent_comm", json_object_new_string(event->parent_comm));
    json_object_object_add(jproc, "cgroup_id", json_object_new_int64(event->cgroup_id));
    json_object_object_add(jobj, "process", jproc);
    
    // Event details
    json_object_object_add(jevent, "type", json_object_new_string(event_type_str(event->type)));
    
    if (event->type == EVENT_IO_URING_SETUP) {
        json_object_object_add(jevent, "entries", json_object_new_int(event->entries));
        json_object_object_add(jevent, "flags", json_object_new_int(event->flags));
    } else if (event->type == EVENT_FILE_OPEN_VIA_URING) {
        json_object_object_add(jevent, "path", json_object_new_string(event->path));
        json_object_object_add(jevent, "flags", json_object_new_int(event->file_flags));
        json_object_object_add(jevent, "mode", json_object_new_int(event->file_mode));
    } else if (event->type == EVENT_SOCKET_CREATE_VIA_URING) {
        json_object_object_add(jevent, "family", json_object_new_int(event->socket_family));
        json_object_object_add(jevent, "type", json_object_new_int(event->socket_type));
        json_object_object_add(jevent, "protocol", json_object_new_int(event->socket_protocol));
    }
    
    json_object_object_add(jobj, "event", jevent);
    
    // Output
    const char *json_str = json_object_to_json_string_ext(jobj, JSON_C_TO_STRING_PLAIN);
    
    if (log_file) {
        fprintf(log_file, "%s\n", json_str);
        fflush(log_file);
    } else {
        printf("%s\n", json_str);
    }
    
    json_object_put(jobj);
}

static void log_event_text(const struct io_uring_event *event)
{
    char timestamp[64];
    time_t sec = event->timestamp_ns / 1000000000;
    struct tm tm_buf;
    struct tm *tm_info = localtime_r(&sec, &tm_buf);
    strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S", tm_info);
    
    char msg[1024];
    int len = snprintf(msg, sizeof(msg),
        "[%s] ALERT: io_uring activity detected | "
        "event=%s pid=%u tid=%u uid=%u comm=%s parent_pid=%u parent_comm=%s cgroup_id=%llu",
        timestamp, event_type_str(event->type),
        event->pid, event->tid, event->uid, event->comm,
        event->parent_pid, event->parent_comm, event->cgroup_id);
    
    if (event->type == EVENT_IO_URING_SETUP) {
        len += snprintf(msg + len, sizeof(msg) - len,
            " | entries=%u flags=0x%x", event->entries, event->flags);
    } else if (event->type == EVENT_FILE_OPEN_VIA_URING && event->path[0]) {
        len += snprintf(msg + len, sizeof(msg) - len,
            " | path=%s flags=0x%x mode=0x%x",
            event->path, event->file_flags, event->file_mode);
    } else if (event->type == EVENT_SOCKET_CREATE_VIA_URING) {
        len += snprintf(msg + len, sizeof(msg) - len,
            " | family=%u type=%u protocol=%u",
            event->socket_family, event->socket_type, event->socket_protocol);
    }
    
    if (use_syslog) {
        syslog(LOG_WARNING, "%s", msg);
    } else if (log_file) {
        fprintf(log_file, "%s\n", msg);
        fflush(log_file);
    } else {
        printf("%s\n", msg);
    }
}

static int handle_event(void *ctx, void *data, size_t data_sz)
{
    const struct io_uring_event *event = data;
    
    if (json_output) {
        log_event_json(event);
    } else {
        log_event_text(event);
    }
    
    return 0;
}

static int load_allowlist(struct io_uring_monitor_bpf *skel, const char *file)
{
    FILE *fp = fopen(file, "r");
    if (!fp) {
        fprintf(stderr, "Failed to open allowlist file %s: %s\n", file, strerror(errno));
        return -1;
    }
    
    char line[256];
    int count = 0;
    __u8 allowed = 1;
    
    while (fgets(line, sizeof(line), fp)) {
        // Skip comments and empty lines
        if (line[0] == '#' || line[0] == '\n') {
            continue;
        }
        
        char *endptr;
        errno = 0;
        unsigned long parsed_pid = strtoul(line, &endptr, 10);
        if (errno != 0 || endptr == line || parsed_pid == 0 || parsed_pid > UINT32_MAX) {
            if (verbose) {
                fprintf(stderr, "Skipping invalid allowlist entry: %s", line);
            }
            continue;
        }
        __u32 pid = (__u32)parsed_pid;
        int fd = bpf_map__fd(skel->maps.allowlist);
        if (bpf_map_update_elem(fd, &pid, &allowed, BPF_ANY) == 0) {
            count++;
            if (verbose) {
                printf("Allowlisted PID: %u\n", pid);
            }
        }
    }
    
    fclose(fp);
    printf("Loaded %d PIDs to allowlist\n", count);
    return 0;
}

static int configure_monitoring(struct io_uring_monitor_bpf *skel)
{
    struct io_uring_config config = {
        .monitor_file_ops = cfg.monitor_file_ops,
        .monitor_socket_ops = cfg.monitor_socket_ops,
        .monitor_setup_only = cfg.monitor_setup_only,
        .alert_threshold = 10,  // Alert if >10 io_uring_setup calls
    };
    
    __u32 key = 0;
    int fd = bpf_map__fd(skel->maps.config_map);
    if (bpf_map_update_elem(fd, &key, &config, BPF_ANY) != 0) {
        fprintf(stderr, "Failed to configure monitoring: %s\n", strerror(errno));
        return -1;
    }
    
    return 0;
}

static void print_usage(const char *prog)
{
    printf("Usage: %s [OPTIONS]\n\n", prog);
    printf("io_uring Security Monitor - Detect io_uring abuse for defense evasion\n\n");
    printf("Options:\n");
    printf("  -f, --file-ops          Monitor file operations via io_uring (LSM hooks)\n");
    printf("  -s, --socket-ops        Monitor socket operations via io_uring (LSM hooks)\n");
    printf("  -a, --allowlist FILE    Load PID allowlist from FILE\n");
    printf("  -o, --output FILE       Write events to FILE instead of stdout\n");
    printf("  -j, --json              Output events in JSON format\n");
    printf("  -S, --syslog            Send events to syslog\n");
    printf("  -d, --daemon            Run as daemon\n");
    printf("  -v, --verbose           Verbose output\n");
    printf("  -h, --help              Show this help\n\n");
    printf("Examples:\n");
    printf("  # Monitor only io_uring_setup (default, lowest overhead):\n");
    printf("  sudo %s\n\n", prog);
    printf("  # Monitor all io_uring activity with JSON output:\n");
    printf("  sudo %s -f -s -j -o /var/log/io_uring_monitor.json\n\n", prog);
    printf("  # Run as daemon with syslog:\n");
    printf("  sudo %s -d -S\n\n", prog);
}

int main(int argc, char **argv)
{
    struct io_uring_monitor_bpf *skel;
    struct ring_buffer *rb = NULL;
    int err;
    
    // Parse command line options
    static struct option long_options[] = {
        {"file-ops", no_argument, 0, 'f'},
        {"socket-ops", no_argument, 0, 's'},
        {"allowlist", required_argument, 0, 'a'},
        {"output", required_argument, 0, 'o'},
        {"json", no_argument, 0, 'j'},
        {"syslog", no_argument, 0, 'S'},
        {"daemon", no_argument, 0, 'd'},
        {"verbose", no_argument, 0, 'v'},
        {"help", no_argument, 0, 'h'},
        {0, 0, 0, 0}
    };
    
    int opt;
    while ((opt = getopt_long(argc, argv, "fsa:o:jSdvh", long_options, NULL)) != -1) {
        switch (opt) {
            case 'f':
                cfg.monitor_file_ops = 1;
                cfg.monitor_setup_only = 0;
                break;
            case 's':
                cfg.monitor_socket_ops = 1;
                cfg.monitor_setup_only = 0;
                break;
            case 'a':
                cfg.allowlist_file = optarg;
                break;
            case 'o':
                cfg.output_file = optarg;
                break;
            case 'j':
                json_output = 1;
                break;
            case 'S':
                use_syslog = 1;
                break;
            case 'd':
                cfg.daemon_mode = 1;
                break;
            case 'v':
                verbose = 1;
                break;
            case 'h':
                print_usage(argv[0]);
                return 0;
            default:
                print_usage(argv[0]);
                return 1;
        }
    }
    
    // Check if running as root
    if (geteuid() != 0) {
        fprintf(stderr, "This program must be run as root\n");
        return 1;
    }
    
    // Set up libbpf logging
    libbpf_set_print(libbpf_print_fn);
    
    // Increase RLIMIT_MEMLOCK for BPF maps
    struct rlimit rlim = {
        .rlim_cur = RLIM_INFINITY,
        .rlim_max = RLIM_INFINITY,
    };
    if (setrlimit(RLIMIT_MEMLOCK, &rlim)) {
        fprintf(stderr, "Failed to increase RLIMIT_MEMLOCK: %s\n", strerror(errno));
        return 1;
    }
    
    // Open output file if specified
    if (cfg.output_file) {
        log_file = fopen(cfg.output_file, "a");
        if (!log_file) {
            fprintf(stderr, "Failed to open output file %s: %s\n",
                    cfg.output_file, strerror(errno));
            return 1;
        }
    }
    
    // Open syslog if requested
    if (use_syslog) {
        openlog("io_uring_monitor", LOG_PID | LOG_CONS, LOG_DAEMON);
    }
    
    printf("Starting io_uring Security Monitor...\n");
    printf("Configuration:\n");
    printf("  Monitor io_uring_setup: yes\n");
    printf("  Monitor file operations: %s\n", cfg.monitor_file_ops ? "yes" : "no");
    printf("  Monitor socket operations: %s\n", cfg.monitor_socket_ops ? "yes" : "no");
    printf("  JSON output: %s\n", json_output ? "yes" : "no");
    printf("  Syslog: %s\n", use_syslog ? "yes" : "no");

    // Daemonize if requested (after printing config so output isn't lost)
    if (cfg.daemon_mode) {
        if (daemon(0, 0) != 0) {
            fprintf(stderr, "Failed to daemonize: %s\n", strerror(errno));
            return 1;
        }
    }
    
    // Load and verify BPF application
    skel = io_uring_monitor_bpf__open();
    if (!skel) {
        fprintf(stderr, "Failed to open BPF skeleton\n");
        return 1;
    }
    
    // Load BPF programs
    err = io_uring_monitor_bpf__load(skel);
    if (err) {
        fprintf(stderr, "Failed to load BPF skeleton: %d\n", err);
        goto cleanup;
    }
    
    // Configure monitoring
    if (configure_monitoring(skel) != 0) {
        goto cleanup;
    }
    
    // Load allowlist if specified
    if (cfg.allowlist_file) {
        if (load_allowlist(skel, cfg.allowlist_file) != 0) {
            goto cleanup;
        }
    }
    
    // Attach BPF programs
    err = io_uring_monitor_bpf__attach(skel);
    if (err) {
        fprintf(stderr, "Failed to attach BPF skeleton: %d\n", err);
        goto cleanup;
    }
    
    printf("eBPF programs loaded and attached successfully\n");
    printf("Monitoring for io_uring activity...\n\n");
    
    // Set up ring buffer polling
    rb = ring_buffer__new(bpf_map__fd(skel->maps.events), handle_event, NULL, NULL);
    if (!rb) {
        err = -1;
        fprintf(stderr, "Failed to create ring buffer\n");
        goto cleanup;
    }
    
    // Set up signal handlers
    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);
    
    // Main event loop
    while (!stop) {
        err = ring_buffer__poll(rb, 100 /* timeout, ms */);
        if (err == -EINTR) {
            err = 0;
            break;
        }
        if (err < 0) {
            fprintf(stderr, "Error polling ring buffer: %d\n", err);
            break;
        }
    }
    
cleanup:
    printf("\nShutting down...\n");
    if (rb) {
        ring_buffer__free(rb);
    }
    io_uring_monitor_bpf__destroy(skel);
    
    if (log_file) {
        fclose(log_file);
    }
    
    if (use_syslog) {
        closelog();
    }
    
    return err != 0;
}


