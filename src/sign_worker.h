/*
 * Signing over USB serial (README.md, "Signing" and "Signing protocol").
 * A worker thread owns the serial session. The GUI thread shows approvals and
 * reports the operator's decision through sign_worker_decide().
 */
#ifndef SSH_BG_SIGN_WORKER_H
#define SSH_BG_SIGN_WORKER_H

#include <stdbool.h>

#include "ssh_bg.h"

/*
 * Switches USB to serial mode and starts the session. Saves the current USB
 * mode in app->saved_usb. Returns NULL if the seed is missing or the switch
 * is refused.
 */
SignWorker* sign_worker_start(SshBgApp* app);

/* Operator decision for the request on screen. approve = true approves, false denies. */
void sign_worker_decide(SignWorker* worker, bool approve);

/* Ends the session, restores the saved USB mode, and frees the worker. */
void sign_worker_stop(SignWorker* worker);

#endif /* SSH_BG_SIGN_WORKER_H */
