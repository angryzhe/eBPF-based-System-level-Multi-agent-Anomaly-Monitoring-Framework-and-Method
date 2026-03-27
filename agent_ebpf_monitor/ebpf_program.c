#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/nsproxy.h>
#include <linux/pid_namespace.h>
#include <linux/in.h>
#include <linux/in6.h>
#include <linux/socket.h>

#define EVT_EXECVE 1
#define EVT_FORK 2
#define EVT_OPEN 3
#define EVT_UNLINK 4
#define EVT_CONNECT 5
#define EVT_SSL_WRITE 6
#define EVT_SSL_READ 7

#define TASK_COMM_LEN 16
#define MAX_PATH_LEN 256
#define IPV6_LEN 16
#define SSL_PAYLOAD_LEN 128

struct ssl_read_args_t {
    const char *buf;
    u32 num;
};

struct event_t {
    u64 ts_ns;
    u32 event_type;
    u32 pid;
    u32 tid;
    u32 ppid;
    char comm[TASK_COMM_LEN];
    char object[MAX_PATH_LEN];
    s32 fd;
    u32 net_family;
    u32 net_ip4;
    u16 net_port;
    u8 net_ip6[IPV6_LEN];
    u64 cgroup_id;
    u32 pid_ns;
    u32 mnt_ns;
    s32 payload_len;
    char payload[SSL_PAYLOAD_LEN];
};

BPF_PERF_OUTPUT(events);
BPF_HASH(ssl_read_args, u64, struct ssl_read_args_t);
BPF_HASH(ssl_read_ex_args, u64, struct ssl_read_args_t);
BPF_PERCPU_ARRAY(tmp_events, struct event_t, 1);

static __always_inline struct event_t *alloc_event(void) {
    u32 key = 0;
    struct event_t *evt = tmp_events.lookup(&key);
    if (!evt) {
        return NULL;
    }
    __builtin_memset(evt, 0, sizeof(*evt));
    return evt;
}

static __always_inline void fill_common(struct event_t *evt, u32 event_type) {
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct nsproxy *nsproxy = NULL;
    struct pid_namespace *pidns = NULL;
    unsigned long mnt_ns_ptr = 0;
    u64 pid_tgid = bpf_get_current_pid_tgid();

    evt->ts_ns = bpf_ktime_get_ns();
    evt->event_type = event_type;
    evt->pid = pid_tgid >> 32;
    evt->tid = (u32)pid_tgid;
    evt->fd = -1;
    evt->ppid = 0;
    bpf_get_current_comm(evt->comm, sizeof(evt->comm));
    evt->cgroup_id = bpf_get_current_cgroup_id();

    bpf_probe_read_kernel(&evt->ppid, sizeof(evt->ppid), &task->real_parent->tgid);
    bpf_probe_read_kernel(&nsproxy, sizeof(nsproxy), &task->nsproxy);
    if (nsproxy) {
        bpf_probe_read_kernel(&pidns, sizeof(pidns), &nsproxy->pid_ns_for_children);
        if (pidns) {
            bpf_probe_read_kernel(&evt->pid_ns, sizeof(evt->pid_ns), &pidns->ns.inum);
        }
        /*
         * Some BCC environments only expose a forward declaration of
         * struct mnt_namespace, so avoid dereferencing mnt_ns here.
         * We keep a stable marker (pointer value truncated to u32)
         * to preserve multi-tenant/container attribution capability.
         */
        bpf_probe_read_kernel(&mnt_ns_ptr, sizeof(mnt_ns_ptr), &nsproxy->mnt_ns);
        evt->mnt_ns = (u32)mnt_ns_ptr;
    }
}

TRACEPOINT_PROBE(syscalls, sys_enter_execve) {
    struct event_t *evt = alloc_event();
    if (!evt) {
        return 0;
    }

    fill_common(evt, EVT_EXECVE);
    bpf_probe_read_user_str(evt->object, sizeof(evt->object), args->filename);
    events.perf_submit(args, evt, sizeof(*evt));
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_openat) {
    struct event_t *evt = alloc_event();
    if (!evt) {
        return 0;
    }

    fill_common(evt, EVT_OPEN);
    bpf_probe_read_user_str(evt->object, sizeof(evt->object), args->filename);
    events.perf_submit(args, evt, sizeof(*evt));
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_unlinkat) {
    struct event_t *evt = alloc_event();
    if (!evt) {
        return 0;
    }

    fill_common(evt, EVT_UNLINK);
    bpf_probe_read_user_str(evt->object, sizeof(evt->object), args->pathname);
    events.perf_submit(args, evt, sizeof(*evt));
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_connect) {
    struct event_t *evt = alloc_event();
    struct sockaddr sa = {};
    if (!evt) {
        return 0;
    }

    fill_common(evt, EVT_CONNECT);
    evt->fd = args->fd;

    bpf_probe_read_user(&sa, sizeof(sa), (void *)args->uservaddr);
    evt->net_family = sa.sa_family;

    if (sa.sa_family == AF_INET) {
        struct sockaddr_in sin = {};
        bpf_probe_read_user(&sin, sizeof(sin), (void *)args->uservaddr);
        evt->net_port = sin.sin_port;
        evt->net_ip4 = sin.sin_addr.s_addr;
    } else if (sa.sa_family == AF_INET6) {
        struct sockaddr_in6 sin6 = {};
        bpf_probe_read_user(&sin6, sizeof(sin6), (void *)args->uservaddr);
        evt->net_port = sin6.sin6_port;
        __builtin_memcpy(evt->net_ip6, sin6.sin6_addr.in6_u.u6_addr8, sizeof(evt->net_ip6));
    }

    events.perf_submit(args, evt, sizeof(*evt));
    return 0;
}

TRACEPOINT_PROBE(sched, sched_process_fork) {
    struct event_t *evt = alloc_event();
    if (!evt) {
        return 0;
    }

    fill_common(evt, EVT_FORK);
    evt->pid = args->child_pid;
    evt->tid = args->child_pid;
    evt->ppid = args->parent_pid;
    __builtin_memcpy(evt->comm, args->child_comm, sizeof(evt->comm));

    events.perf_submit(args, evt, sizeof(*evt));
    return 0;
}

int probe_ssl_write(struct pt_regs *ctx, void *ssl, const char *buf, int num) {
    struct event_t *evt = alloc_event();
    u32 copy_len = 0;
    if (!evt) {
        return 0;
    }
    if (num <= 0) {
        return 0;
    }
    copy_len = (u32)num;

    fill_common(evt, EVT_SSL_WRITE);
    if (copy_len > SSL_PAYLOAD_LEN) {
        copy_len = SSL_PAYLOAD_LEN;
    }
    if (copy_len > 0) {
        evt->payload_len = copy_len;
        /*
         * Use constant read size for verifier friendliness on older kernels/BCC.
         * payload_len still carries the effective byte length for user-space.
         */
        bpf_probe_read_user(evt->payload, SSL_PAYLOAD_LEN, buf);
    }

    events.perf_submit(ctx, evt, sizeof(*evt));
    return 0;
}

int probe_ssl_read_entry(struct pt_regs *ctx, void *ssl, void *buf, int num) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    struct ssl_read_args_t args = {};

    args.buf = (const char *)buf;
    if (num > 0) {
        args.num = (u32)num;
    }
    ssl_read_args.update(&pid_tgid, &args);
    return 0;
}

int probe_ssl_read_return(struct pt_regs *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    struct ssl_read_args_t *args = ssl_read_args.lookup(&pid_tgid);
    struct event_t *evt = alloc_event();
    int ret = PT_REGS_RC(ctx);
    u32 copy_len = 0;
    u32 max_num = 0;

    if (!args || !evt) {
        return 0;
    }
    if (ret <= 0) {
        ssl_read_args.delete(&pid_tgid);
        return 0;
    }
    if (args->num <= 0) {
        ssl_read_args.delete(&pid_tgid);
        return 0;
    }
    copy_len = (u32)ret;
    max_num = (u32)args->num;

    fill_common(evt, EVT_SSL_READ);
    if (copy_len > SSL_PAYLOAD_LEN) {
        copy_len = SSL_PAYLOAD_LEN;
    }
    if (max_num > SSL_PAYLOAD_LEN) {
        max_num = SSL_PAYLOAD_LEN;
    }
    if (copy_len > max_num) {
        copy_len = max_num;
    }
    if (copy_len > 0) {
        evt->payload_len = copy_len;
        /* Keep helper size constant to avoid unbounded-R2 verifier rejection. */
        bpf_probe_read_user(evt->payload, SSL_PAYLOAD_LEN, args->buf);
    }

    events.perf_submit(ctx, evt, sizeof(*evt));
    ssl_read_args.delete(&pid_tgid);
    return 0;
}

int probe_ssl_write_ex(struct pt_regs *ctx, void *ssl, const char *buf, u64 num, void *written) {
    struct event_t *evt = alloc_event();
    u32 copy_len = 0;
    if (!evt) {
        return 0;
    }
    if (num == 0) {
        return 0;
    }
    copy_len = (u32)num;

    fill_common(evt, EVT_SSL_WRITE);
    if (copy_len > SSL_PAYLOAD_LEN) {
        copy_len = SSL_PAYLOAD_LEN;
    }
    if (copy_len > 0) {
        evt->payload_len = copy_len;
        bpf_probe_read_user(evt->payload, SSL_PAYLOAD_LEN, buf);
    }

    events.perf_submit(ctx, evt, sizeof(*evt));
    return 0;
}

int probe_ssl_read_ex_entry(struct pt_regs *ctx, void *ssl, void *buf, u64 num, void *readbytes) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    struct ssl_read_args_t args = {};

    args.buf = (const char *)buf;
    if (num > 0) {
        args.num = (u32)num;
    }
    ssl_read_ex_args.update(&pid_tgid, &args);
    return 0;
}

int probe_ssl_read_ex_return(struct pt_regs *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    struct ssl_read_args_t *args = ssl_read_ex_args.lookup(&pid_tgid);
    struct event_t *evt = alloc_event();
    int ret = PT_REGS_RC(ctx);
    u32 copy_len = 0;

    if (!args || !evt) {
        return 0;
    }
    if (ret <= 0 || args->num == 0) {
        ssl_read_ex_args.delete(&pid_tgid);
        return 0;
    }

    copy_len = args->num;
    fill_common(evt, EVT_SSL_READ);
    if (copy_len > SSL_PAYLOAD_LEN) {
        copy_len = SSL_PAYLOAD_LEN;
    }
    if (copy_len > 0) {
        evt->payload_len = copy_len;
        bpf_probe_read_user(evt->payload, SSL_PAYLOAD_LEN, args->buf);
    }

    events.perf_submit(ctx, evt, sizeof(*evt));
    ssl_read_ex_args.delete(&pid_tgid);
    return 0;
}
