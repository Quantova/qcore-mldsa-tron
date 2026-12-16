// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Quantova. Author Paul O'Neil, founder of Quantova.
package org.tron.common.crypto.pqc.transport;

import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Demo of the hybrid handshake between two nodes. Checks the roundtrip, the
 * tamper rejection and the hybrid property, and exits non zero on any failure.
 *
 * Shape of the real thing. Each node already puts a signing identity in its
 * HelloMessage. This adds the node's X25519 and ML-KEM-768 public keys to the
 * same hello, the dialler returns an ephemeral X25519 key and an ML-KEM
 * ciphertext, and both sides end up with one transport secret.
 *
 * Author Paul O'Neil, founder of Quantova.
 */
public final class HybridHandshakeDemo {

  private static int failures = 0;

  private static void check(String name, boolean ok) {
    System.out.printf("  %-56s %s%n", name, ok ? "ok" : "FAIL");
    if (!ok) {
      failures++;
    }
  }

  public static void main(String[] args) {
    SecureRandom rng = new SecureRandom();

    System.out.println("TRON hybrid node handshake, reference demo");
    System.out.println("X25519 and ML-KEM-768 combined, secret safe unless both break");
    System.out.println();

    // Two nodes, each with its static hello keys. In the live hello these sit
    // beside the TIP-899 witness signing key.
    HybridHandshake.Node alice = HybridHandshake.newNode(rng);
    HybridHandshake.Node bob = HybridHandshake.newNode(rng);
    System.out.printf("  bob advertises X25519 pub %dB and ML-KEM-768 pub %dB in his hello%n",
        bob.x25519PublicKey().length, bob.mlkemPublicKey().length);

    // Alice dials Bob. Her hello carries the ephemeral X25519 key and the ct.
    HybridHandshake.Dial dial = HybridHandshake.initiator(
        bob.x25519PublicKey(), bob.mlkemPublicKey(), rng);
    System.out.printf("  alice sends ephemeral X25519 pub %dB and ML-KEM ct %dB%n",
        dial.x25519EphemeralPublicKey.length, dial.ciphertext.length);

    byte[] bobSecret = HybridHandshake.responderComplete(
        bob, dial.x25519EphemeralPublicKey, dial.ciphertext);

    System.out.println();
    check("both nodes derive the same 32 byte transport secret",
        dial.secret.length == 32 && Arrays.equals(dial.secret, bobSecret));

    // flip a byte in the ciphertext, the responder should land on a different secret
    byte[] ctBad = dial.ciphertext.clone();
    ctBad[0] ^= 0x01;
    byte[] bobOnBadCt = HybridHandshake.responderComplete(
        bob, dial.x25519EphemeralPublicKey, ctBad);
    check("a flipped ciphertext bit breaks the shared secret",
        !Arrays.equals(dial.secret, bobOnBadCt));

    // flip a byte in the ephemeral key, same expectation
    byte[] ephBad = dial.x25519EphemeralPublicKey.clone();
    ephBad[0] ^= 0x01;
    byte[] bobOnBadEph = HybridHandshake.responderComplete(bob, ephBad, dial.ciphertext);
    check("a flipped ephemeral key bit breaks the shared secret",
        !Arrays.equals(dial.secret, bobOnBadEph));

    // the ct is bound to bob's key, so another node cannot complete the dial
    HybridHandshake.Node mallory = HybridHandshake.newNode(rng);
    byte[] malloryOnDial = HybridHandshake.responderComplete(
        mallory, dial.x25519EphemeralPublicKey, dial.ciphertext);
    check("a dial addressed to bob does not complete at another node",
        !Arrays.equals(dial.secret, malloryOnDial));

    // break X25519 alone (hand over ss_x), the secret still needs ss_pq
    byte[] ssX = new byte[32];
    byte[] ssPq = new byte[32];
    rng.nextBytes(ssX);
    rng.nextBytes(ssPq);
    byte[] t = HybridHandshake.transcript(new byte[32], new byte[32], new byte[1184], new byte[1088]);
    byte[] withPq = HybridHandshake.combine(ssX, ssPq, t);
    byte[] withoutPq = HybridHandshake.combine(ssX, new byte[32], t);
    check("knowing only the X25519 secret does not give the transport secret",
        !Arrays.equals(withPq, withoutPq));

    System.out.println();
    if (failures == 0) {
      System.out.println("RESULT  every check passed, the hybrid handshake agrees and fails closed");
      System.exit(0);
    }
    System.out.println("RESULT  " + failures + " check(s) failed");
    System.exit(1);
  }
}
