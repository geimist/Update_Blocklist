/*
 * Applies the DSM block list to Web Station and the reverse proxy through nginx.
 *
 * Top rule: nobody may lose access to the device. Whenever something fails or
 * is unclear, the extra protection is dropped, never the access.
 *
 *   conf.d/dsm.autoban.conf    "allow all;" keeps the DSM interface out of it
 *   conf.d/http.autoban.conf   only includes the folder /run/autoban
 *   /run/autoban/list.conf     the rules. /run is empty after a restart, so
 *                              nginx always boots without them.
 *
 * Exit codes: 0 = protection is active, 3 = it is off (see "reason"),
 * 4 = "stuck": the files are gone, but nginx did not reload and may still use
 * the old rules (every further run tries again), 1 = internal error.
 */
#ifndef AUTOBAN_NGINX_GUARD_H
#define AUTOBAN_NGINX_GUARD_H

#include <sys/stat.h>

#include "net_rules.h"

#define NGX_ACTIVE 0
#define NGX_OFF 3
#define NGX_STUCK 4

/* now = 1 applies every change at once. Otherwise lists that only grew are
 * applied at most every 15 minutes, and everything else at once. If the rules
 * would slow down nginx too much, only a part of the block list is used. */
int nginx_guard_apply(const char *sqlite, const char *db, int now);
int nginx_guard_remove(void);
int nginx_guard_status(void);
/* Prints how the rules treat one address: allowed, blocked or none. Changes nothing. */
int nginx_guard_lookup(const char *sqlite, const char *db, const char *address);

/* For the hit counter. The lists are sorted. Returns NULL or the reason of a failure. */
const char *nginx_guard_lists(const char *sqlite, const char *db, struct net_list *allow, struct net_list *deny);
/* Marks the ports nginx listens on, except those of the DSM interface. Needs root. */
void nginx_guard_web_ports(unsigned char web[65536]);
/*
 * Reads the blocked networks nginx uses now, which can be fewer than in the list
 * of DSM. "seen" remembers the file. Returns 1 if deny was read again.
 */
int nginx_guard_rules(struct net_list *deny, struct stat *seen);

#endif
