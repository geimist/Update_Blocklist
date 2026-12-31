/*
 * Test tool, not part of the package: sends TCP packets with any source address
 * to this device itself. For hit_device_test.sh, needs root.
 *
 * hit_send SOURCE TARGET PORT [COUNT [FLAGS [FIRST_SOURCE_PORT [PER_SECOND]]]]
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static unsigned int add(const unsigned char *p, size_t n, unsigned int c)
{
    size_t i;
    for (i = 0; i < n; i++)
        c += i % 2 == 0 ? (unsigned int)p[i] << 8 : p[i];
    return c;
}

int main(int argc, char **argv)
{
    unsigned char p[60], src[16], dst[16], *tcp;
    int v6, i, on = 1, fd, sent = 0;
    int count = argc > 4 ? atoi(argv[4]) : 1, flags = argc > 5 ? atoi(argv[5]) : 2;
    int first = argc > 6 ? atoi(argv[6]) : 20000, rate = argc > 7 ? atoi(argv[7]) : 0;
    size_t head, alen;
    struct sockaddr_storage to;
    socklen_t tolen;

    if (argc < 4)
        return 2;
    v6 = strchr(argv[1], ':') != NULL;
    head = v6 ? 40 : 20;
    alen = v6 ? 16 : 4;
    if (inet_pton(v6 ? AF_INET6 : AF_INET, argv[1], src) != 1 || inet_pton(v6 ? AF_INET6 : AF_INET, argv[2], dst) != 1)
        return 2;
    memset(&to, 0, sizeof to);
    if (v6) {
        struct sockaddr_in6 *t = (void *)&to;
        t->sin6_family = AF_INET6;
        memcpy(&t->sin6_addr, dst, 16);
        tolen = sizeof *t;
    } else {
        struct sockaddr_in *t = (void *)&to;
        t->sin_family = AF_INET;
        memcpy(&t->sin_addr, dst, 4);
        tolen = sizeof *t;
    }
    fd = socket(v6 ? AF_INET6 : AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (fd < 0 || (!v6 && setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &on, sizeof on) != 0)) {
        perror("socket");
        return 1;
    }
    for (i = 0; i < count; i++) {
        unsigned int c;
        int sport = 1024 + (first + i) % 64000, dport = atoi(argv[3]);
        memset(p, 0, sizeof p);
        tcp = p + head;
        if (v6) {
            p[0] = 0x60; p[5] = 20; p[6] = 6; p[7] = 64;
            memcpy(p + 8, src, 16);
            memcpy(p + 24, dst, 16);
        } else {
            p[0] = 0x45; p[3] = 40; p[8] = 64; p[9] = 6;
            memcpy(p + 12, src, 4);
            memcpy(p + 16, dst, 4);
        }
        tcp[0] = (unsigned char)(sport >> 8); tcp[1] = (unsigned char)sport;
        tcp[2] = (unsigned char)(dport >> 8); tcp[3] = (unsigned char)dport;
        tcp[12] = 0x50; tcp[13] = (unsigned char)flags; tcp[14] = 0x20;
        c = add(tcp, 20, add(src, alen, add(dst, alen, 6 + 20)));
        while (c >> 16)
            c = (c & 0xffff) + (c >> 16);
        tcp[16] = (unsigned char)(~c >> 8); tcp[17] = (unsigned char)~c;
        if (sendto(fd, p, head + 20, 0, (struct sockaddr *)&to, tolen) > 0)
            sent++;
        if (rate > 0 && i % 10 == 9)
            usleep((useconds_t)(10 * 1000000LL / rate));
    }
    printf("sent %d\n", sent);
    return sent == count ? 0 : 1;
}
