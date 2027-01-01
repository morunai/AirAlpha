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
//   for (step = 0; (n = aa_ble_wake_start(step, address, tag, out)); ++step)
//       write out, read one answer, stop unless aa_ble_wake_done is 1
//   aa_ble_wake_stop, the same way
//
// WHEN. REPORTED by others: a device takes each advertisement only once, and may miss it.
//   while searching          all steps again about every 12 s, with a new tag and address
//   selection to Accept      leave the last one on, unchanged: a new one may disturb the question
//   before /Upload, at the end, and after any failure    stop. Wi-Fi may share the antenna
// One project also pauses for 6 s before each new one after the fifth, for devices to forget.
//
// THE CAMERA'S OWN ADVERTISEMENT IS OVERWRITTEN: a controller has one set of address, parameters,
// data and on/off for these commands, and no command that reads them back. stop only turns off
// ours. Afterwards the backend must write what the camera's software had set, and turn it on only
// if it was on, or have that software set it again. On one other camera that software writes it
// only when it starts. What it is here, and how to restore it, is UNKNOWN until measured: until
// then a backend must not run this.
//
// PRIVACY. The advertisement tells nothing about the user: the contact hashes in it are zero,
// so receivers in Contacts Only mode do not react. Tag and address must be random and change
// together, or they link one search to the next. Sending it says nothing about who is near, and
// an answer over AWDL is not trust.
//
// FORMAT, from owly (MIT), docs/SPEC.md BLE-1 to BLE-5 and proto/ble.rs. Version 3 is what it
// sends and says that current Apple devices answer, every 100 ms. Unknown there: what the tag and
// the byte before it mean, and whether version 1 still wakes current iPhones.

enum { AA_BLE_WAKE_MAX = 36 };

// Steps 0 to 4: stop an earlier advertisement, address, parameters, data, start. Returns the
// size, or 0 after the last step. address is 6 random bytes. Its type bits are set here.
// tag is 3 random bytes for version 3. NULL gives the older version 1, which has none.
// Step 0 may be refused by the controller if nothing was running: ignore its status.
size_t aa_ble_wake_start(unsigned step, const uint8_t address[6], const uint8_t tag[3],
                         uint8_t out[AA_BLE_WAKE_MAX]);
size_t aa_ble_wake_stop(uint8_t out[AA_BLE_WAKE_MAX]);

// Looks for the answer to command, as written above, in what has been received so far.
// 1 accepted, 0 not complete yet, -1 refused, or not H4 events. Other events are skipped.
int aa_ble_wake_done(const uint8_t *command, const uint8_t *in, size_t size);
#endif
