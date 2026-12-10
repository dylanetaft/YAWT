#include "net_util.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

int test_net_open_socket(struct sockaddr_in *sa) {
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (fd < 0) return -1;
  memset(sa, 0, sizeof(*sa));
  sa->sin_family = AF_INET;
  sa->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  sa->sin_port = 0;
  if (bind(fd, (const struct sockaddr *)sa, sizeof(*sa)) != 0) {
    close(fd);
    return -1;
  }
  socklen_t len = sizeof(*sa);
  if (getsockname(fd, (struct sockaddr *)sa, &len) != 0) {
    close(fd);
    return -1;
  }
  return fd;
}

int test_net_make_cert(const char *prefix, TestCert *out) {
  memset(out, 0, sizeof(*out));
  snprintf(out->dir, sizeof(out->dir), "/tmp/%s_XXXXXX", prefix);
  if (!mkdtemp(out->dir)) {
    fprintf(stderr, "mkdtemp: %s\n", strerror(errno));
    out->dir[0] = '\0';
    return 0;
  }
  snprintf(out->cert, sizeof(out->cert), "%s/cert.pem", out->dir);
  snprintf(out->key, sizeof(out->key), "%s/key.pem", out->dir);

  char cmd[512];
  snprintf(cmd, sizeof(cmd),
           "openssl req -x509 -newkey rsa:2048 -keyout '%s' -out '%s' "
           "-days 1 -nodes -subj '/CN=localhost' >/dev/null 2>&1",
           out->key, out->cert);
  if (system(cmd) != 0) {
    fprintf(stderr, "openssl req failed (is openssl installed?)\n");
    return 0;
  }
  return 1;
}

void test_net_cleanup_cert(TestCert *cert) {
  if (!cert || !cert->dir[0]) return;
  unlink(cert->cert);
  unlink(cert->key);
  rmdir(cert->dir);
  cert->dir[0] = '\0';
}

double test_now(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}
