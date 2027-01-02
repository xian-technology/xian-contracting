#define _POSIX_C_SOURCE 200809L
/* One spend per process. Accept only the fixed ABI on anonymous pipes. */
#include "xian_matrict.h"
#include "xmt_internal.h"
#include <errno.h>
#include <signal.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

static uint8_t input[XMT_SPEND_IN + 8], output[XMT_SPEND_OUT];

static int is_pipe(int fd) {
  struct stat st;
  return fstat(fd, &st) == 0 && (S_ISFIFO(st.st_mode) || S_ISSOCK(st.st_mode));
}

static int transfer(int fd, uint8_t *p, size_t left) {
  while (left) {
    ssize_t n = fd == STDIN_FILENO ? read(fd, p, left) : write(fd, p, left);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      return 0;
    p += n;
    left -= (size_t)n;
  }
  return 1;
}

int main(int argc, char **argv) {
  int fee = argc == 2 && !strcmp(argv[1], "--fee");
  size_t size = XMT_SPEND_IN + (fee ? 8 : 0);
  const struct rlimit no_core = {0, 0};
  if ((argc != 1 && !fee) || setrlimit(RLIMIT_CORE, &no_core) ||
      signal(SIGPIPE, SIG_IGN) == SIG_ERR || !is_pipe(STDIN_FILENO) ||
      !is_pipe(STDOUT_FILENO))
    return 1;
  uint8_t extra;
  int ok = transfer(STDIN_FILENO, input, size) &&
           read(STDIN_FILENO, &extra, 1) == 0 &&
           xmt_call(fee ? XMT_SPEND_FEE : XMT_SPEND, input, size, output, sizeof(output)) == XMT_OK;
  xmt_wipe(input, sizeof(input));
  if (ok)
    ok = transfer(STDOUT_FILENO, output, sizeof(output));
  xmt_wipe(output, sizeof(output));
  return !ok;
}
