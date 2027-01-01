#ifndef AIRALPHA_BLE_WAKE_H
#define AIRALPHA_BLE_WAKE_H
#include <stddef.h>
#include <stdint.h>

// The Bluetooth LE advertisement that makes nearby Apple devices turn on AWDL and answer
// AirDrop discovery. Only encodes HCI commands and checks their answers, in the H4 (UART)
// format of the Bluetooth Core Specification. No I/O, clock or randomness.
//
// The caller owns a controller that is already running, and nothing else may use it
// meanwhile. Whether and how the camera's own Bluetooth software can share or release its
// controller is NOT KNOWN. Resetting it or loading its firmware is not done here.
//
//   for (step = 0; (n = aa_ble_wake_start(step, address, out)); ++step)
//       write out, read one answer, stop unless aa_ble_wake_done is 1
//   aa_ble_wake_stop, the same way, before /Upload: Wi-Fi may share the antenna
//
// PRIVACY. The advertisement is the same for everyone: the contact hashes in it are zero, so
// receivers in Contacts Only mode do not react. Use a new random address for each search.
// Sending it says nothing about who is near, and an answer over AWDL is not trust.

enum { AA_BLE_WAKE_MAX = 36 };

// Steps 0 to 4: stop an earlier advertisement, address, parameters, data, start. Returns the
// size, or 0 after the last step. address is 6 random bytes. Its type bits are set here.
// Step 0 may be refused by the controller if nothing was running: ignore its status.
size_t aa_ble_wake_start(unsigned step, const uint8_t address[6], uint8_t out[AA_BLE_WAKE_MAX]);
size_t aa_ble_wake_stop(uint8_t out[AA_BLE_WAKE_MAX]);

// Looks for the answer to command, as written above, in what has been received so far.
// 1 accepted, 0 not complete yet, -1 refused, or not H4 events. Other events are skipped.
int aa_ble_wake_done(const uint8_t *command, const uint8_t *in, size_t size);
#endif
