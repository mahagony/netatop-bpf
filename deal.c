#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <errno.h>
#include <sys/sem.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <bpf/bpf.h>
#include "netatop.h"
#include "deal.h"

// void deal(int fd, struct netpertask *npt)
// {
//     if (npt->type == 'g') { 
//         deal_process(fd);
//     } 
//     // else if (npt->type == 't'){
//     //     if (bpf_map_lookup_elem(tid_map_fd, &pid, stats) != 0) {
//     //         return;
//     //     }
//     // } 
// }
/*
 * the number of exited processes in the elapsed interval
*/
#define MAX_EXITED 40960     /* = TASK_MAX_ENTRIES of the map */
int exited_num = 0;
unsigned long long exited_pid[MAX_EXITED];
int client_flag = -1;    /* fd of the client whose requests purge exited pids */

/*
 * send one whole record; the stream must never be left in the middle of
 * one, so a short write counts as a failure (the caller drops the client)
 */
int send_record(int fd, const struct netpertask *npt)
{
    ssize_t n;

    do {
        n = send(fd, npt, sizeof(*npt), MSG_NOSIGNAL);
    } while (n < 0 && errno == EINTR);

    return n == sizeof(*npt) ? 0 : -1;
}

/*
 * send the counters of all processes to the client on fd;
 * returns -1 if the client could not be written to
 */
int deal_process(int fd)
{
    int ret = 0;

    unsigned long long lookup_key, next_key;
    unsigned long long *prev_key = NULL;	/* NULL: start at the first key */

    struct taskcount *stats = calloc(nr_cpus, sizeof(struct taskcount));
    if (stats == NULL)
        return 0;       /* out of memory: reply with an empty list */

    /*
     * delete exited process
    */
    for (int i = 0; i < exited_num; i++) {
        /* the pid may have been reused since: keep the new process */
        if (kill(exited_pid[i], 0) && errno == ESRCH)
            bpf_map_delete_elem(tgid_map_fd, &exited_pid[i]);
    }
    exited_num = 0;
    while(bpf_map_get_next_key(tgid_map_fd, prev_key, &next_key) == 0) {
        lookup_key = next_key;
        prev_key = &lookup_key;
        /* on failure stats still holds the previous process' counters */
        if (bpf_map_lookup_elem(tgid_map_fd, &next_key, stats) != 0)
            continue;
        if (fd == client_flag && exited_num < MAX_EXITED &&
            kill(next_key, 0) && errno == ESRCH) {
            exited_pid[exited_num++] = next_key;
        }

        // printf("%-6d %-16lld %-6lld %-16lld %-6lld\n", next_key.pid, task_count_process.tcprcvpacks, task_count_process.tcprcvbytes, task_count_process.udprcvpacks, task_count_process.udprcvbytes);

        struct taskcount data = {
            .tcpsndpacks = 0,
            .tcpsndbytes = 0,
            .tcprcvpacks = 0,
            .tcprcvbytes = 0,
            .udpsndpacks = 0,
            .udpsndbytes = 0,
            .udprcvpacks = 0,
            .udprcvbytes = 0,
        };

        for (int i = 0; i < nr_cpus; i++) {
            data.tcpsndpacks += stats[i].tcpsndpacks;
            data.tcpsndbytes += stats[i].tcpsndbytes;
            data.tcprcvpacks += stats[i].tcprcvpacks;
            data.tcprcvbytes += stats[i].tcprcvbytes;
            data.udpsndpacks += stats[i].udpsndpacks;
            data.udpsndbytes += stats[i].udpsndbytes;
            data.udprcvpacks += stats[i].udprcvpacks;
            data.udprcvbytes += stats[i].udprcvbytes;
        } 
        // 如果字节数超过2^64?
        // if (data.tcpsndbytes >  || data.tcprcvbytes || data.udpsndbytes|| data.udprcvbytes) 
        // 	bpf_map_delete_elem(tgid_map_fd, &next_key);            
        
        struct netpertask npt;

        memset(&npt, 0, sizeof(npt));   // no stack bytes in the padding
        npt.id = next_key;
        npt.tc = data;

        if (send_record(fd, &npt) < 0) {
            ret = -1;
            break;
        }
    }
    free(stats);
    return ret;
}
