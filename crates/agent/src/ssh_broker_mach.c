/* Small, bounded Mach wire layer. Identity comes ONLY from the kernel trailer. */
#include <mach/mach.h>
#include <servers/bootstrap.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fileport.h>
#include <sys/socket.h>
#include <sys/resource.h>
#include <libproc.h>
#include <fcntl.h>
#include <unistd.h>

static void cp_zero(void *ptr, size_t length) {
    volatile unsigned char *p = ptr;
    while (length--) *p++ = 0;
}
#define CP_MAX (4u * 1024u * 1024u)
#define CP_MAGIC 0x43505334
struct cp_message { mach_msg_header_t h; uint32_t length; unsigned char data[]; };

int cp_mach_allocate(uint32_t *port) {
    return mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, port);
}
void cp_mach_destroy(uint32_t port) { if (port) mach_port_destroy(mach_task_self(), port); }
void cp_mach_release(uint32_t port) { if (port) mach_port_deallocate(mach_task_self(), port); }
int cp_mach_alive(uint32_t port) {
    mach_port_type_t type = 0;
    return mach_port_type(mach_task_self(), port, &type) == KERN_SUCCESS && (type & MACH_PORT_TYPE_SEND);
}
/* Used by transport regressions; zero also means no send right is installed. */
uint32_t cp_mach_send_refs(uint32_t port) {
    mach_port_urefs_t refs = 0;
    if (mach_port_get_refs(mach_task_self(), port, MACH_PORT_RIGHT_SEND, &refs)) return 0;
    return refs;
}
int cp_mach_publish(const char *name, uint32_t port) {
    kern_return_t r = mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND);
    if (r) return r;
    r = bootstrap_register(bootstrap_port, (char *)name, port);
    return r;
}
void cp_mach_unpublish(const char *name, uint32_t own) {
    mach_port_t found = 0;
    if (bootstrap_look_up(bootstrap_port, (char *)name, &found) == KERN_SUCCESS) {
        if (found == own) { kern_return_t ignored = bootstrap_register(bootstrap_port, (char *)name, MACH_PORT_NULL); (void)ignored; }
        cp_mach_release(found);
    }
}
int cp_mach_lookup(const char *name, uint32_t *port) {
    return bootstrap_look_up(bootstrap_port, (char *)name, port);
}
int cp_mach_send(uint32_t destination, uint32_t reply_receive, const unsigned char *data, uint32_t length) {
    if (length > CP_MAX) return KERN_INVALID_ARGUMENT;
    size_t size = round_msg(sizeof(struct cp_message) + length);
    struct cp_message *m = calloc(1, size);
    if (!m) return KERN_RESOURCE_SHORTAGE;
    m->h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, reply_receive ? MACH_MSG_TYPE_MAKE_SEND : 0);
    m->h.msgh_size = (mach_msg_size_t)size;
    m->h.msgh_remote_port = destination;
    m->h.msgh_local_port = reply_receive;
    m->h.msgh_id = CP_MAGIC;
    m->length = length;
    memcpy(m->data, data, length);
    int r = mach_msg(&m->h, MACH_SEND_MSG | MACH_SEND_TIMEOUT, m->h.msgh_size, 0, 0, 2000, 0);
    /* Failed sends may copy rights back as MOVE_SEND. Release only those copies;
       COPY_SEND/MAKE_SEND in the untouched header still belong to the caller. */
    if (r == MACH_SEND_TIMED_OUT || r == MACH_SEND_INVALID_DEST || r == MACH_SEND_INTERRUPTED) {
        mach_msg_type_name_t kind = MACH_MSGH_BITS_LOCAL(m->h.msgh_bits);
        if (MACH_PORT_VALID(m->h.msgh_local_port) &&
            (kind == MACH_MSG_TYPE_MOVE_SEND || kind == MACH_MSG_TYPE_MOVE_SEND_ONCE)) {
            cp_mach_release(m->h.msgh_local_port);
            m->h.msgh_local_port = MACH_PORT_NULL;
        }
        mach_msg_destroy(&m->h);
    }
    cp_zero(m, size);
    free(m);
    return r;
}
/* 0=message, 1=timeout, 2=rejected malformed input, otherwise OS error. */
int cp_mach_receive(uint32_t port, uint32_t timeout_ms, unsigned char *out, uint32_t capacity,
                    uint32_t *length, uint32_t *reply, unsigned char *audit) {
    if (capacity > CP_MAX) return KERN_INVALID_ARGUMENT;
    size_t capacity_wire = round_msg(sizeof(struct cp_message) + capacity) + sizeof(mach_msg_max_trailer_t);
    struct cp_message *m = calloc(1, capacity_wire);
    if (!m) return KERN_RESOURCE_SHORTAGE;
    mach_msg_option_t options = MACH_RCV_MSG | MACH_RCV_TIMEOUT |
        MACH_RCV_TRAILER_TYPE(MACH_MSG_TRAILER_FORMAT_0) | MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT);
    int r = mach_msg(&m->h, options, 0, (mach_msg_size_t)capacity_wire, port, timeout_ms, 0);
    if (r == MACH_RCV_TIMED_OUT) { free(m); return 1; }
    /* Without MACH_RCV_LARGE, an oversized message is removed rather than poisoning the queue. */
    if (r) { free(m); return r == MACH_RCV_TOO_LARGE ? 2 : r; }
    size_t end = round_msg(m->h.msgh_size);
    int valid = !(m->h.msgh_bits & MACH_MSGH_BITS_COMPLEX) &&
        m->h.msgh_id == CP_MAGIC && m->h.msgh_size >= sizeof(*m) &&
        m->length <= capacity && m->length <= CP_MAX &&
        m->length <= m->h.msgh_size - sizeof(*m) &&
        m->h.msgh_size == round_msg(sizeof(*m) + m->length) &&
        end + sizeof(mach_msg_audit_trailer_t) <= capacity_wire;
    mach_msg_audit_trailer_t *tr = (void *)((unsigned char *)m + end);
    if (valid) valid = tr->msgh_trailer_type == MACH_MSG_TRAILER_FORMAT_0 &&
        tr->msgh_trailer_size >= sizeof(*tr) && end + tr->msgh_trailer_size <= capacity_wire;
    /* Requests transfer a SEND right; responses intentionally carry no reply right. */
    if (valid && m->h.msgh_remote_port && MACH_MSGH_BITS_REMOTE(m->h.msgh_bits) != MACH_MSG_TYPE_PORT_SEND) valid = 0;
    if (valid) {
        *length = m->length;
        memcpy(out, m->data, m->length);
        memcpy(audit, &tr->msgh_audit, sizeof(tr->msgh_audit));
        *reply = m->h.msgh_remote_port;
        m->h.msgh_remote_port = MACH_PORT_NULL; /* transfer exactly this right to Rust */
    }
    mach_msg_destroy(&m->h); /* also disposes unsolicited vouchers/complex-message rights */
    cp_zero(m, capacity_wire);
    free(m);
    return valid ? 0 : 2;
}

/* Separate reply format: one private socket right, never an arbitrary descriptor list.
   The original SSH message decoder continues to reject ALL complex messages. */
#define CP_STREAM_MAGIC 0x43504631
struct cp_stream_message {
    mach_msg_header_t h;
    mach_msg_body_t body;
    mach_msg_port_descriptor_t stream;
};
int cp_mach_send_stream(uint32_t destination, int fd) {
    fileport_t port = FILEPORT_NULL;
    if (fileport_makeport(fd, &port)) return KERN_INVALID_ARGUMENT;
    struct cp_stream_message m = {0};
    m.h.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0) | MACH_MSGH_BITS_COMPLEX;
    m.h.msgh_size = sizeof(m);
    m.h.msgh_remote_port = destination;
    m.h.msgh_id = CP_STREAM_MAGIC;
    m.body.msgh_descriptor_count = 1;
    m.stream.name = port;
    m.stream.disposition = MACH_MSG_TYPE_COPY_SEND;
    m.stream.type = MACH_MSG_PORT_DESCRIPTOR;
    int r = mach_msg(&m.h, MACH_SEND_MSG | MACH_SEND_TIMEOUT, sizeof(m), 0, 0, 2000, 0);
    if (r == MACH_SEND_TIMED_OUT || r == MACH_SEND_INVALID_DEST || r == MACH_SEND_INTERRUPTED)
        mach_msg_destroy(&m.h);
    cp_mach_release(port); /* COPY_SEND leaves our original right owned here. */
    return r;
}
int cp_mach_receive_stream(uint32_t port, uint32_t timeout_ms, int *fd, unsigned char *audit) {
    union {
        mach_msg_header_t alignment;
        unsigned char bytes[sizeof(struct cp_stream_message) + sizeof(mach_msg_max_trailer_t)];
    } wire = {0};
    struct cp_stream_message *m = (void *)wire.bytes;
    *fd = -1;
    int r = mach_msg(&m->h, MACH_RCV_MSG | MACH_RCV_TIMEOUT |
        MACH_RCV_TRAILER_TYPE(MACH_MSG_TRAILER_FORMAT_0) | MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT),
        0, sizeof(wire), port, timeout_ms, 0);
    if (r == MACH_RCV_TIMED_OUT) return 1;
    if (r) return r == MACH_RCV_TOO_LARGE ? 2 : r;
    size_t end = round_msg(m->h.msgh_size);
    int valid = m->h.msgh_id == CP_STREAM_MAGIC && m->h.msgh_size == sizeof(*m) &&
        (m->h.msgh_bits & MACH_MSGH_BITS_COMPLEX) && !m->h.msgh_remote_port &&
        m->body.msgh_descriptor_count == 1 && m->stream.type == MACH_MSG_PORT_DESCRIPTOR &&
        m->stream.disposition == MACH_MSG_TYPE_PORT_SEND &&
        end + sizeof(mach_msg_audit_trailer_t) <= sizeof(wire);
    mach_msg_audit_trailer_t *tr = (void *)(wire.bytes + end);
    if (valid) valid = tr->msgh_trailer_type == MACH_MSG_TRAILER_FORMAT_0 &&
        tr->msgh_trailer_size >= sizeof(*tr) && end + tr->msgh_trailer_size <= sizeof(wire);
    if (valid) {
        int received = fileport_makefd(m->stream.name);
        if (received >= 0) {
            struct sockaddr address = {0};
            socklen_t length = sizeof(address), type_length = sizeof(int);
            int type = 0, one = 1;
            valid = getsockname(received, &address, &length) == 0 && address.sa_family == AF_UNIX &&
                getsockopt(received, SOL_SOCKET, SO_TYPE, &type, &type_length) == 0 && type == SOCK_STREAM &&
                fcntl(received, F_SETFD, FD_CLOEXEC) == 0 &&
                setsockopt(received, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) == 0;
            if (valid) {
                *fd = received;
                memcpy(audit, &tr->msgh_audit, sizeof(tr->msgh_audit));
            } else close(received);
        } else valid = 0;
    }
    mach_msg_destroy(&m->h);
    cp_zero(&wire, sizeof(wire));
    return valid ? 0 : 2;
}

/* Unlike executable identity / wall-clock birth time, this stays fixed across exec
   and is not reused when the PID is allocated to a later process. */
uint64_t cp_process_start(uint32_t pid) {
    struct rusage_info_v0 usage = {0};
    if (!pid || pid > INT32_MAX || proc_pid_rusage((int)pid, RUSAGE_INFO_V0, (rusage_info_t *)&usage)) return 0;
    return usage.ri_proc_start_abstime;
}
