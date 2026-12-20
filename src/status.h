#ifndef FLOWCOIN_STATUS_H
#define FLOWCOIN_STATUS_H

/* Status codes returned by every fallible FlowCoin function.
 * Callers must check the return value; library functions never
 * exit, abort, or print anything. */
typedef enum {
    FC_OK = 0,
    FC_ERROR_INVALID_ARGUMENT = 1,
    FC_ERROR_OUT_OF_MEMORY = 2,
    FC_ERROR_IO = 3,
    FC_ERROR_DECODE = 4,
    FC_ERROR_CONSENSUS = 5
} fc_status;

#endif /* FLOWCOIN_STATUS_H */
