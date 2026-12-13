/* SPDX-License-Identifier: Apache-2.0 */
/* QNX phase 2: the owner's gated requests to the store daemon, shared by the daemon (src/qnx/stored.hpp), the
 * console's `trustmem add|retire|owner-notes --via DEV` (src/qnx/owner_client.hpp) and a test probe: plain C.
 *
 * Each request is one devctl() on an open DEV. What the caller sends after the devctl header:
 *   struct trustmem_req, then exactly `len` bytes: the note's text (ADD), the note's id in decimal (RETIRE), nothing
 *   (OWNER_NOTES).
 * What the daemon sends back, always with devctl status EOK so that the message arrives:
 *   struct trustmem_rep, then `len` bytes: a message, or OWNER_NOTES' JSON. `len` is the full length even when the
 *   caller's buffer was smaller: a caller that gets len larger than its buffer asks again with a larger one.
 * `status` is 0 for success, else an errno value: EMSGSIZE (over the bound, refused before anything else is read),
 * EACCES (the sender does not hold the ability), EINVAL (the text or the id breaks today's rules, or a malformed
 * request), EIO (the store failed).
 */
#ifndef TRUSTMEM_QNX_OWNER_PROTO_H
#define TRUSTMEM_QNX_OWNER_PROTO_H

#include <devctl.h>
#include <stdint.h>

#define TRUSTMEM_ABILITY "trustmem/owner_add"

struct trustmem_req {
    uint32_t len;    /* bytes that follow */
    uint32_t flags;  /* 0, except RETIRE may set TRUSTMEM_RETIRE_CHECK; anything else is a malformed request */
};

/* RETIRE with this flag checks only: the same ability and the same rules, nothing changes, and on success the reply
 * carries the note's text, so the console can show the owner the note before asking yes (as `retire --store` does). */
#define TRUSTMEM_RETIRE_CHECK 1u

struct trustmem_rep {
    int32_t status;  /* 0, or an errno value */
    uint32_t len;    /* bytes of message or JSON that follow (the full length) */
};

#define DCMD_TRUSTMEM_ADD __DIOTF(_DCMD_MISC, 0x54, struct trustmem_req)
#define DCMD_TRUSTMEM_RETIRE __DIOTF(_DCMD_MISC, 0x55, struct trustmem_req)
#define DCMD_TRUSTMEM_OWNER_NOTES __DIOTF(_DCMD_MISC, 0x56, struct trustmem_req)

/* The bounds on `len`, checked before the payload is read (plan 2.2, rule 23). */
#define TRUSTMEM_ADD_MAX 4000u    /* kMaxNoteBytes in src/trustmem.cpp (a static_assert there holds them equal) */
#define TRUSTMEM_RETIRE_MAX 18u   /* the id rule of `trustmem retire`: at most 18 digits */

#define TRUSTMEM_REFUSED "refused: this request needs the owner's console"

#endif
