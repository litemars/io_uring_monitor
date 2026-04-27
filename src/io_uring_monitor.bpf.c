#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "io_uring_monitor.h"

char LICENSE[] SEC("license") = "GPL";

// Ring buffer for sending events to userspace
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);  // 256KB ring buffer
} events SEC(".maps");

// Allowlist: PIDs that are permitted to use io_uring
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);    // PID
    __type(value, __u8);   // 1 = allowed, 0 = alert
    __uint(max_entries, 1024);
} allowlist SEC(".maps");

// Track io_uring usage per process for rate limiting
struct usage_stats {
    __u64 setup_count;
    __u64 first_seen_ns;
    __u64 last_seen_ns;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);    // PID
    __type(value, struct usage_stats);
    __uint(max_entries, 4096);
} usage_tracking SEC(".maps");

// Configuration map
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct io_uring_config);
    __uint(max_entries, 1);
} config_map SEC(".maps");

// Helper to get configuration
static __always_inline struct io_uring_config *get_config(void)
{
    __u32 key = 0;
    return bpf_map_lookup_elem(&config_map, &key);
}

// Helper to check if PID is allowlisted
static __always_inline bool is_allowlisted(__u32 pid)
{
    __u8 *allowed = bpf_map_lookup_elem(&allowlist, &pid);
    return allowed && *allowed == 1;
}

// Helper to populate common event fields
static __always_inline void populate_event_common(struct io_uring_event *event)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    
    event->pid = bpf_get_current_pid_tgid() >> 32;
    event->tid = bpf_get_current_pid_tgid() & 0xFFFFFFFF;
    
    __u64 uid_gid = bpf_get_current_uid_gid();
    event->uid = uid_gid & 0xFFFFFFFF;
    event->gid = uid_gid >> 32;
    
    event->timestamp_ns = bpf_ktime_get_ns();
    bpf_get_current_comm(&event->comm, sizeof(event->comm));
    
    // Get cgroup ID for container correlation
    event->cgroup_id = bpf_get_current_cgroup_id();
    
    // Get parent process info
    struct task_struct *parent = BPF_CORE_READ(task, real_parent);
    if (parent) {
        event->parent_pid = BPF_CORE_READ(parent, tgid);
        BPF_CORE_READ_STR_INTO(&event->parent_comm, parent, comm);
    }
}

// Track io_uring_setup syscall - PRIMARY DETECTION POINT
SEC("tracepoint/syscalls/sys_enter_io_uring_setup")
int trace_io_uring_setup(struct trace_event_raw_sys_enter *ctx)
{
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    // Check allowlist
    if (is_allowlisted(pid)) {
        return 0;
    }
    
    // Update usage statistics
    struct usage_stats *stats = bpf_map_lookup_elem(&usage_tracking, &pid);
    struct usage_stats new_stats = {};
    __u64 now = bpf_ktime_get_ns();
    
    if (stats) {
        new_stats = *stats;
        new_stats.setup_count++;
        new_stats.last_seen_ns = now;
    } else {
        new_stats.setup_count = 1;
        new_stats.first_seen_ns = now;
        new_stats.last_seen_ns = now;
    }
    bpf_map_update_elem(&usage_tracking, &pid, &new_stats, BPF_ANY);
    
    // Create event
    struct io_uring_event *event;
    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        return 0;
    }
    
    __builtin_memset(event, 0, sizeof(*event));
    populate_event_common(event);
    event->type = EVENT_IO_URING_SETUP;
    
    // Extract io_uring_setup parameters from syscall args
    event->entries = (__u32)ctx->args[0];  // nr_entries
    
    bpf_ringbuf_submit(event, 0);
    return 0;
}

// LSM hook: Monitor file_open to detect io_uring file operations
SEC("lsm/file_open")
int BPF_PROG(monitor_file_open, struct file *file)
{
    struct io_uring_config *cfg = get_config();
    if (!cfg || !cfg->monitor_file_ops) {
        return 0;  // File monitoring disabled
    }
    
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    // Only monitor processes that have used io_uring
    struct usage_stats *stats = bpf_map_lookup_elem(&usage_tracking, &pid);
    if (!stats || stats->setup_count == 0) {
        return 0;  // This process hasn't used io_uring
    }
    
    
    struct io_uring_event *event;
    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        return 0;
    }
    
    __builtin_memset(event, 0, sizeof(*event));
    populate_event_common(event);
    event->type = EVENT_FILE_OPEN_VIA_URING;
    
    // Extract file information: read dentry directly from kernel file struct
    struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);

    // Read filename
    struct qstr d_name = BPF_CORE_READ(dentry, d_name);
    bpf_probe_read_kernel_str(&event->path, sizeof(event->path), d_name.name);
    
    event->file_flags = BPF_CORE_READ(file, f_flags);
    event->file_mode = BPF_CORE_READ(file, f_mode);
    
    bpf_ringbuf_submit(event, 0);
    return 0;  // Always allow (monitoring only, not enforcement)
}

// LSM hook: Monitor socket creation
SEC("lsm/socket_create")
int BPF_PROG(monitor_socket_create, int family, int type, int protocol, int kern)
{
    struct io_uring_config *cfg = get_config();
    if (!cfg || !cfg->monitor_socket_ops) {
        return 0;
    }
    
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    // Only monitor processes that have used io_uring
    struct usage_stats *stats = bpf_map_lookup_elem(&usage_tracking, &pid);
    if (!stats || stats->setup_count == 0) {
        return 0;
    }
    
    struct io_uring_event *event;
    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        return 0;
    }
    
    __builtin_memset(event, 0, sizeof(*event));
    populate_event_common(event);
    event->type = EVENT_SOCKET_CREATE_VIA_URING;
    
    event->socket_family = family;
    event->socket_type = type;
    event->socket_protocol = protocol;
    
    bpf_ringbuf_submit(event, 0);
    return 0;  // Always allow (monitoring only)
}

// Kprobe fallback for older kernels without LSM BPF support
#if defined(__TARGET_ARCH_x86)
SEC("kprobe/__x64_sys_io_uring_setup")
#elif defined(__TARGET_ARCH_arm64)
SEC("kprobe/__arm64_sys_io_uring_setup")
#else
SEC("kprobe/sys_io_uring_setup")
#endif
int kprobe_io_uring_setup(struct pt_regs *ctx)
{
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    
    if (is_allowlisted(pid)) {
        return 0;
    }
    
    struct io_uring_event *event;
    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        return 0;
    }
    
    __builtin_memset(event, 0, sizeof(*event));
    populate_event_common(event);
    event->type = EVENT_IO_URING_SETUP;
    
    // Extract syscall arguments from registers
    event->entries = (__u32)PT_REGS_PARM1(ctx);
    
    bpf_ringbuf_submit(event, 0);
    return 0;
}
