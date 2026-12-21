// Copyright (c) 2026 Kristian Pilatovich
// Distributed under the MIT software license, see the accompanying
// file LICENSE or https://opensource.org/license/mit.

// Known answers for transport_tests.c, written by transport_vectors.py from a
// model of the transport over the transcriptions of FIPS 203, SP 800-185 and
// RFC 8439. Do not edit; run the script again.

#ifndef TEST_TRANSPORT_VECTORS_H
#define TEST_TRANSPORT_VECTORS_H

#include <stddef.h>
#include <stdint.h>

// The inputs are bytes of the test pattern: the seed of the initiator is its
// first 64, the random bytes of the responder are the 32 after them, and the
// name of the network starts at byte TRANSPORT_NETWORK_AT.
enum : size_t {
    TRANSPORT_NETWORK_AT = 96,
    TRANSPORT_RESPONDER_AT = 1000,
};

// An exchange with a name of the network of the given length. The two messages
// are given by their SHAKE256 of 64 bytes, in hex as the session identifier is.
struct transport_exchange {
    size_t network_len;
    const char *initiation;
    const char *response;
    const char *session;
};

static const struct transport_exchange transport_exchanges[] = {
    {0,
     "efca31dda49195df53ff4c2b5d872e5c018c8278262b52ffedfd38a88b815fbd"
     "9683d093d44363f6d65909e76f9779eceae499aceed10920782ecffec5ffceb8",
     "b66e3ce4488aa08aef3b874fa68ae9330071bc083abe18c168f5c5dbbd8fdf43"
     "769e61c67f9e426fe08aaf2e819203e1b2f03bd178aeeb5e622eb3de16530c3d",
     "e26be230804dd58c0cde6c98e56907035fc7da4b49de725c64058608e8d6bbac"},
    {1,
     "efca31dda49195df53ff4c2b5d872e5c018c8278262b52ffedfd38a88b815fbd"
     "9683d093d44363f6d65909e76f9779eceae499aceed10920782ecffec5ffceb8",
     "b66e3ce4488aa08aef3b874fa68ae9330071bc083abe18c168f5c5dbbd8fdf43"
     "769e61c67f9e426fe08aaf2e819203e1b2f03bd178aeeb5e622eb3de16530c3d",
     "8a427ab46b37c1c90c68260569d5161c9338ee61890ae1f2029c751cc8f6b15f"},
    {20,
     "efca31dda49195df53ff4c2b5d872e5c018c8278262b52ffedfd38a88b815fbd"
     "9683d093d44363f6d65909e76f9779eceae499aceed10920782ecffec5ffceb8",
     "b66e3ce4488aa08aef3b874fa68ae9330071bc083abe18c168f5c5dbbd8fdf43"
     "769e61c67f9e426fe08aaf2e819203e1b2f03bd178aeeb5e622eb3de16530c3d",
     "38a73c64344acc50d8a58ba1a223b64affa3ec1378444cd7ef0ceffa23b3d4d6"},
    {135,
     "efca31dda49195df53ff4c2b5d872e5c018c8278262b52ffedfd38a88b815fbd"
     "9683d093d44363f6d65909e76f9779eceae499aceed10920782ecffec5ffceb8",
     "b66e3ce4488aa08aef3b874fa68ae9330071bc083abe18c168f5c5dbbd8fdf43"
     "769e61c67f9e426fe08aaf2e819203e1b2f03bd178aeeb5e622eb3de16530c3d",
     "be4c5348418961171dcdbee145b161e00790a512ea6c9adabd3ab538f997fc79"},
    {136,
     "efca31dda49195df53ff4c2b5d872e5c018c8278262b52ffedfd38a88b815fbd"
     "9683d093d44363f6d65909e76f9779eceae499aceed10920782ecffec5ffceb8",
     "b66e3ce4488aa08aef3b874fa68ae9330071bc083abe18c168f5c5dbbd8fdf43"
     "769e61c67f9e426fe08aaf2e819203e1b2f03bd178aeeb5e622eb3de16530c3d",
     "ec04bff3c6fd78770fcc9bd51de875f1e68bab995ba9cb7934d9078e1b5ba39e"},
    {137,
     "efca31dda49195df53ff4c2b5d872e5c018c8278262b52ffedfd38a88b815fbd"
     "9683d093d44363f6d65909e76f9779eceae499aceed10920782ecffec5ffceb8",
     "b66e3ce4488aa08aef3b874fa68ae9330071bc083abe18c168f5c5dbbd8fdf43"
     "769e61c67f9e426fe08aaf2e819203e1b2f03bd178aeeb5e622eb3de16530c3d",
     "b7e24f8dfa13208cf160fc018ef29634efec02c1470df3716cf1980ae2aadcfc"},
    {300,
     "efca31dda49195df53ff4c2b5d872e5c018c8278262b52ffedfd38a88b815fbd"
     "9683d093d44363f6d65909e76f9779eceae499aceed10920782ecffec5ffceb8",
     "b66e3ce4488aa08aef3b874fa68ae9330071bc083abe18c168f5c5dbbd8fdf43"
     "769e61c67f9e426fe08aaf2e819203e1b2f03bd178aeeb5e622eb3de16530c3d",
     "d2bca2be0069779af329c2e4f24d8036d0c67022203f5f2456b12bd298dcf221"},
};

// The lengths of the contents of the packets that each side sends after the
// first exchange above. Packet i of the initiator holds the bytes of the pattern
// from byte i on, and packet i of the responder those from byte
// TRANSPORT_RESPONDER_AT + i on.
static const size_t transport_lengths[] = {
    0, 1, 13, 63, 64, 65, 447, 448, 449, 511, 512, 513,
    1000, 1023, 1024, 1025, 4096, 65535, 65536, 70000, 0, 37, 74, 111,
    148, 185, 222, 259, 296, 33, 70, 107, 144, 181, 218, 255,
    292, 29, 66, 103, 140, 177, 214, 251, 288, 25, 62, 99,
    136, 173, 210, 247, 284, 21, 58, 95, 132, 169, 206, 243,
};

// SHAKE256 with 64 bytes of output over the packets of each side, one after
// another.
static const char transport_from_initiator[] =
    "fb49e210157e70a3c5162fa712c91ba0e59c6b4cb276c14e9d48d0ef2fbc42f3"
    "747a346cb104ba3fd6ae4fd0d1dd894c8dca339b8e2fa04dbcedc7d21b7e15e4";

static const char transport_from_responder[] =
    "f3520b154fcfa94c8fed1fccb495bd62dafbd53bcfc34789f6b7d8dda2a9ed8a"
    "1d1fb396da4c66927d85983887d17b92faedb5c61479e550950b7633b2ba8697";

// The session identifier of the initiator in the first exchange, had the first
// byte of the response reached it with its lowest bit changed.
static const char transport_session_of_changed[] =
    "43378c59b6b1baa0ac926f0b9c832bb6d7fe5291501e10f7cc2fa2a194763cee";

// A direction at packet number TRANSPORT_FAR: its key is the first 32 bytes of
// the pattern and its mask the three after them. SHAKE256 with 64 bytes of
// output over its next two packets, whose contents are the bytes of the pattern
// that follow, TRANSPORT_FAR_CONTENTS for each.
enum : uint64_t { TRANSPORT_FAR = 0x0807060504030201 };
enum : size_t { TRANSPORT_FAR_CONTENTS = 100 };

static const char transport_far[] =
    "c9b9245532f0546ededbf0caae9710bbe32776e0319e05b9fd49fc1af8c0ccd1"
    "e372ea4e7d01055c4c0a6761af2747ae5a565e019535de6be6b4a5d49e208c6e";

#endif
