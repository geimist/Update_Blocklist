/*
 * Counts new TCP connections from addresses in the DSM block list. It only
 * listens: no packet is changed or held back, and the block list is only read.
 *
 * Root is needed to open the sockets, to read the block list and to find the
 * ports of nginx. After that the process gives up root for good. To read a new
 * list it ends and is started again by autoban-counter.sh.
 *
 * Output on stdout, one line each:
 *   hit HOUR WEB_OPEN WEB_DENIED OTHER   sums to be added to the table "hits"
 *   reload                               start me again, the list has changed
 * The sums of the current hour are in the file HIT_LIVE in /run. No address is ever stored.
 *
 * Exit codes: 0 = reload or ended by a signal, 1 = error, 5 = already running.
 */
#ifndef AUTOBAN_HIT_COUNTER_H
#define AUTOBAN_HIT_COUNTER_H

#include <sys/types.h>

#define HIT_LIVE "autoban.hits"
#define HIT_BUSY 5

int hit_counter_run(const char *sqlite, const char *db, uid_t uid, gid_t gid);

#endif
