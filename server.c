#include <error.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <stdio.h>
#include <syslog.h>
#include <string.h>
#include <signal.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/ipc.h>
#include <sys/sem.h>
#include <errno.h>
#include <zlib.h>
#include <time.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/statvfs.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <sys/epoll.h>
#include <arpa/inet.h>
#include <sys/un.h>
#include "server.h"
#include "netatop.h"
#include "deal.h"

static volatile sig_atomic_t cleanup_and_go = 0;

/*
** connected clients; a request is one struct netpertask, which can
** arrive in pieces on the stream socket
*/
#define MAX_CLIENTS 64
#define SEND_TIMEOUT 5  // seconds

struct client {
    int     fd;         // -1: free slot
    size_t  rcvd;       // bytes of the current request received so far
    char    req[sizeof(struct netpertask)];
};

static struct client clients[MAX_CLIENTS];

/*
** signal catchers:
**    set flag to be verified in main loop to cleanup and terminate
*/
static void
cleanup_flag(int sig)
{
	cleanup_and_go = sig;
}

/*
** drop a client connection; unload the bpf program when it was the last one
*/
static void
close_client(int epoll_fd, struct client *c)
{
    epoll_ctl(epoll_fd, EPOLL_CTL_DEL, c->fd, NULL);
    close(c->fd);

    /*
    ** exited processes are purged from the map during the requests of
    ** one client only; hand that role over to a remaining client
    */
    if (c->fd == client_flag)
    {
        client_flag = -1;
        for (int k = 0; k < MAX_CLIENTS; k++)
            if (clients[k].fd != -1 && &clients[k] != c)
            {
                client_flag = clients[k].fd;
                break;
            }
    }
    c->fd = -1;

    struct sembuf semdecr = {1, -1, SEM_UNDO};
    if ( semop(semid, &semdecr, 1) == -1)
    {
        printf("cannot decrement semaphore\n");
        exit(3);
    }
    if (NUMCLIENTS == 0)
    {
        /*
        ** The last client connection is closed，
        ** unload bpf program.
        */
        bpf_destroy(skel);
    }
}

/*
* Create a server endpoint of a connection.
*/
int serv_listen()
{
    int            sock_fd, rval = 0;
    int            epoll_fd = -1;
    socklen_t      len;
    struct sockaddr_un    un, cli_un;
    char *name = NETATOP_SOCKET;
    
    /* create a UNIX domain stream socket */
    if((sock_fd = socket(AF_UNIX, SOCK_STREAM, 0)) < 0)
        return(-1);
    unlink(name);    /* in case it already exists */

    /* fill in socket address structure */
    memset(&un, 0, sizeof(un));
    un.sun_family = AF_UNIX;
    strcpy(un.sun_path, name);
    len = offsetof(struct sockaddr_un, sun_path) + strlen(name);

    /*
    ** bind the name to the descriptor; the socket file is created
    ** without group/other access so nobody can connect before the chmod
    */
    mode_t oldmask = umask(077);
    int bound = bind(sock_fd, (struct sockaddr *)&un, len);
    umask(oldmask);
    if(bound < 0)
    {
        close(sock_fd);
        return(-2);
    }
    /* tell kernel we're a server; queue up to a full client table */
    if(listen(sock_fd, MAX_CLIENTS) < 0)
    {
        rval = -3;
        goto errout;
    }

    /*
    ** root only: the counters reveal the network activity of every
    ** process on the system, and atop connects with root privileges
    */
    if(chmod(un.sun_path, 0600) < 0)
    {
        rval = -4;
        goto errout;
    }

    struct sigaction	sigcleanup;

	/*
 	** prepare cleanup signal handler
	*/
	memset(&sigcleanup, 0, sizeof sigcleanup);
	sigemptyset(&sigcleanup.sa_mask);
	sigcleanup.sa_handler	= cleanup_flag;
	(void) sigaction(SIGTERM, &sigcleanup, (struct sigaction *)0);

    /*
	** signal handling
	*/
	(void) signal(SIGHUP, SIG_IGN);

	/*
	** a client that disconnects while we are replying must not
	** kill the daemon: get EPIPE from send() instead
	*/
	(void) signal(SIGPIPE, SIG_IGN);

	(void) sigaction(SIGINT,  &sigcleanup, (struct sigaction *)0);
	(void) sigaction(SIGQUIT, &sigcleanup, (struct sigaction *)0);
	(void) sigaction(SIGTERM, &sigcleanup, (struct sigaction *)0);


    struct epoll_event ev, events[1000];
    epoll_fd = epoll_create(1);   /* create an epoll handle; size hint ignored on modern kernels */
    if (epoll_fd < 0)
    {
        rval = -5;
        goto errout;
    }
    for (int k = 0; k < MAX_CLIENTS; k++)
        clients[k].fd = -1;

    ev.data.ptr = NULL;     /* NULL: the listening socket, else a struct client */
    ev.events = EPOLLIN;    /* set the type of event to handle */
    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, sock_fd, &ev) < 0) /* register epoll events */
    {
        rval = -6;
        goto errout;
    }
   
    while(! cleanup_and_go)
    {
        int fd_num = epoll_wait(epoll_fd, events, 1000, 1000);
        for (int i = 0; i < fd_num; i++)
        {
            struct client *c = events[i].data.ptr;

            if (c == NULL) // new client
            {
                len = sizeof(un);
                int conn_fd;
                if((conn_fd = accept(sock_fd, (struct sockaddr *)&cli_un, &len)) < 0)
                {
                    /*
                    ** transient (EINTR, ECONNABORTED, out of fds...):
                    ** keep serving the clients we have
                    */
                    perror("accept");
                    continue;
                }

                for (int k = 0; k < MAX_CLIENTS && c == NULL; k++)
                    if (clients[k].fd == -1)
                        c = &clients[k];
                if (c == NULL)  // table full: refuse
                {
                    close(conn_fd);
                    continue;
                }
                // Confirm the number of clients connected to netatop
                int num = semctl(semid, 1, GETVAL, 0);
                if ( num == 0)
                {
                    // If there is no client connection before new
                    // connection, the bpf program will not be loaded.
                    if (bpf_attach(skel) != 0)
                    {
                        // no counters to serve: refuse the client
                        close(conn_fd);
                        continue;
                    }
                    client_flag = conn_fd;
                }

                /*
                ** replies are written with blocking sends: bound how long a
                ** client that stops reading can stall the whole daemon
                */
                struct timeval sndtimeo = { .tv_sec = SEND_TIMEOUT };
                setsockopt(conn_fd, SOL_SOCKET, SO_SNDTIMEO,
                           &sndtimeo, sizeof(sndtimeo));

                c->fd = conn_fd;
                c->rcvd = 0;

                ev.data.ptr = c;
                ev.events = EPOLLIN;
                epoll_ctl(epoll_fd, EPOLL_CTL_ADD, conn_fd, &ev);

                struct sembuf semincr = {1, +1, SEM_UNDO};
                if ( semop(semid, &semincr, 1) == -1)
                {
                    printf("cannot increment semaphore\n");
                    exit(3);
                }
            }
            else    // request, hang-up or error on a client connection
            {
                struct netpertask npt;
                ssize_t n = recv(c->fd, c->req + c->rcvd,
                                 sizeof(c->req) - c->rcvd, 0);
                if (n < 0 && (errno == EINTR || errno == EAGAIN))
                    continue;
                if (n <= 0)     // closed by the client, or broken
                {
                    close_client(epoll_fd, c);
                    continue;
                }

                // one reply per complete request, not per recv()
                c->rcvd += n;
                if (c->rcvd < sizeof(c->req))
                    continue;
                c->rcvd = 0;

                // end-of-list marker: id 0, everything else zeroed too
                memset(&npt, 0, sizeof(npt));
                if (deal_process(c->fd) < 0 || send_record(c->fd, &npt) < 0)
                    close_client(epoll_fd, c);  // not reading, or gone
            }
        }
    }

errout:
    // delete NETATOP_SOCKET (we bound it, so it is ours)
    unlink(name);
    close(sock_fd);
    if (epoll_fd >= 0)
        close(epoll_fd);
    return(rval);
}