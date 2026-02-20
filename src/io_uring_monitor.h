#ifndef __IO_URING_MONITOR_H
#define __IO_URING_MONITOR_H

#define TASK_COMM_LEN 16
#define MONITOR_PATH_MAX 256
#define MAX_ARGS 6

// Event types for different io_uring activities
enum event_type {
    EVENT_IO_URING_SETUP = 1,
    EVENT_FILE_OPEN_VIA_URING = 2,
    EVENT_SOCKET_CREATE_VIA_URING = 3,
    EVENT_FILE_READ_VIA_URING = 4,
    EVENT_FILE_WRITE_VIA_URING = 5,
};

// Main event structure sent from kernel to userspace
struct io_uring_event {
    // Process information
    __u32 pid;
    __u32 tid;
    __u32 uid;
    __u32 gid;
    __u64 timestamp_ns;
    char comm[TASK_COMM_LEN];
    
    // Event details
    enum event_type type;
    
    // io_uring_setup specific
    __u32 entries;
    __u32 flags;
    
    // File operation details
    char path[MONITOR_PATH_MAX];
    __u32 file_flags;
    __u16 file_mode;
    
    // Socket details
    __u32 socket_family;
    __u32 socket_type;
    __u32 socket_protocol;
    
    // Context
    __u64 cgroup_id;
    __u32 parent_pid;
    char parent_comm[TASK_COMM_LEN];
};

// Configuration structure for allowlisting
struct io_uring_config {
    __u32 monitor_file_ops;
    __u32 monitor_socket_ops;
    __u32 monitor_setup_only;
    __u32 alert_threshold;  // Alert after N io_uring_setup calls in window
};

#endif /* __IO_URING_MONITOR_H */
