// SPDX-License-Identifier: GPL-2.0-only
/* BPI-R4 manual restore. Both candidate trees have already been checked.
 * Only fitrw is the commit authority. Never rename a live root on NVMe.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE 2
#endif

static int record(const char *file, const char *line)
{
	int fd = open(file, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
	if (fd < 0)
		return -1;
	int err = dprintf(fd, "%s\n", line) < 0 || fsync(fd);
	return close(fd) || err;
}

int main(int argc, char **argv)
{
	/* Run in the private staging directory directly below fitrw. */
	struct stat old, next, root, candidate;
	char pair[256], final[160];
	int flags = O_DIRECTORY | O_RDONLY | O_NOFOLLOW, disk, fit, len;
	if (argc != 6 || (strcmp(argv[1], "../.nvme-root") &&
	    strcmp(argv[1], "../.r4-nvme-root")))
		return 1;

	fit = open("..", flags);
	disk = open(argv[5], flags);
	if (fit < 0 || disk < 0 || stat("/", &root) || fstat(disk, &candidate) ||
	    candidate.st_dev != root.st_dev || candidate.st_ino == root.st_ino ||
	    lstat("../upper", &old) || lstat("upper", &next) ||
	    !S_ISDIR(old.st_mode) || !S_ISDIR(next.st_mode) ||
	    old.st_dev != next.st_dev || old.st_ino == next.st_ino)
		return 1;

	/* After a reset on either side of the exchange, preinit resolves the
	 * slot using the inode of the actual upper, never a timestamp. */
	len = snprintf(pair, sizeof(pair), "%s %s %ju %s %ju", argv[2], argv[3],
		       (uintmax_t)old.st_ino, argv[4], (uintmax_t)next.st_ino);
	if (len < 0 || (size_t)len >= sizeof(pair))
		return 1;
	len = snprintf(final, sizeof(final), "%s %s", argv[2], argv[4]);
	if (len < 0 || (size_t)len >= sizeof(final))
		return 1;
	if (record("pair", pair) || record("final", final) ||
	    syncfs(disk) || syncfs(fit) || rename("pair", argv[1]) || syncfs(fit))
		return 1;

	/* No non-atomic fallback, including on unsupported filesystems. */
	if (syscall(SYS_renameat2, AT_FDCWD, "upper", fit, "upper", RENAME_EXCHANGE))
		return 1;
	if (syncfs(fit) || rename("final", argv[1]) || syncfs(fit))
		return 2;
	return 0;
}
