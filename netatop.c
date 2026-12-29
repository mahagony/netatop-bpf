// SPDX-License-Identifier: (LGPL-2.1 OR BSD-2-Clause)
/* Copyright (c) 2021 Sartura
 * Based on minimal.c by Facebook */

#include <stdio.h>
#include <unistd.h>
#include <signal.h>
#include <string.h>
#include <errno.h>
#include <dirent.h>
#include <ctype.h>
#include <sys/sem.h>
#include <sys/resource.h>
#include <bpf/libbpf.h>
#include "netatop.skel.h"
#include "netatop.h"
#include "server.h"
#include "deal.h"

static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args)
{
	return vfprintf(stderr, format, args);
}

static volatile sig_atomic_t stop;
struct netatop_bpf *skel;
int semid;
int tgid_map_fd;
int tid_map_fd;
int nr_cpus;


static void usage(const char *prog)
{
	fprintf(stderr, "usage: %s [-f]\n"
			"  -f  stay in the foreground (for systemd)\n", prog);
	exit(2);
}

int main(int argc, char **argv)
{
	int foreground = 0, opt;

	while ((opt = getopt(argc, argv, "f")) != -1) {
		switch (opt) {
		case 'f':
			foreground = 1;
			break;
		default:
			usage(argv[0]);
		}
	}
	if (optind < argc)
		usage(argv[0]);

	/*
	** create the semaphore group and initialize it;
	** if it already exists, verify if a netatop bpf 
	** program is already running. And 
	** 
	*/
	/*
	** in one atomic semop: fail if semaphore 0 is not zero (another
	** daemon holds it), otherwise raise it
	*/
	struct sembuf		semtake[2] = {
		{0,  0, IPC_NOWAIT},
		{0, +1, SEM_UNDO|IPC_NOWAIT},
	};
	if ( (semid = semget(SEMAKEY, 0, 0)) >= 0)	// exists?
	{
		/* early, friendly check; the semop below is the real one */
		if ( semctl(semid, 0, GETVAL, 0) == 1)
		{
			fprintf(stderr, "Another netatop bpf program is already running!\n");
			exit(3);
		}
	}
	else
	{
		if ( (semid = semget(SEMAKEY, 2, 0600|IPC_CREAT|IPC_EXCL)) >= 0)
		{
			// Initialize the number of netatop bpf program
			(void) semctl(semid, 0, SETVAL, 0);
			// Initialize the number of atop Clients
			(void) semctl(semid, 1, SETVAL, 0);
		}
		else
		{
			perror("cannot create semaphore");
			exit(3);
		}
	}

	nr_cpus = libbpf_num_possible_cpus();
	if (nr_cpus <= 0) {
		fprintf(stderr, "Failed to get the number of CPUs: %d\n", nr_cpus);
		exit(1);
	}

	libbpf_set_strict_mode(LIBBPF_STRICT_ALL);
	/* Set up libbpf errors and debug info callback */
	libbpf_set_print(libbpf_print_fn);

	/* Open load and verify BPF application */
	skel = netatop_bpf__open_and_load();
	if (!skel) {
		fprintf(stderr, "Failed to open BPF skeleton\n");
		return 1;
	}

	tgid_map_fd = bpf_object__find_map_fd_by_name(skel->obj, "tgid_net_stat");
	// tid_map_fd = bpf_object__find_map_fd_by_name(skel->obj, "tid_net_stat");

	if (!foreground) {
		pid_t pid = fork();
		if (pid < 0) {
			perror("fork");
			exit(1);
		}
		if (pid > 0)
			exit(0);
		setsid();
	}

	/*
	** raise semaphore to define a busy netatop; done in the child, so
	** that SEM_UNDO releases it when the daemon exits
	*/
	if ( semop(semid, semtake, 2) == -1)
	{
		if (errno == EAGAIN)
			fprintf(stderr, "Another netatop bpf program is already running!\n");
		else
			perror("cannot increment semaphore");
		exit(3);
	}

	serv_listen();
}

/*
 * returns 0 on success; on failure the skeleton stays loaded and usable,
 * so a later client can retry
 */
int bpf_attach(struct netatop_bpf *skel)
{
	int err;
	err = netatop_bpf__attach(skel);
	if (err) {
		fprintf(stderr, "Failed to attach BPF skeleton: %d\n", err);
		bpf_destroy(skel);	/* undo a partial attach */
	}
	return err;
}

void bpf_destroy(struct netatop_bpf *skel)
{
	if (!skel->skeleton)
		return;
	if (skel->skeleton->progs)
		bpf_object__detach_skeleton(skel->skeleton);
}

void cleanup(struct netatop_bpf *skel)
{
	netatop_bpf__destroy(skel);
}
