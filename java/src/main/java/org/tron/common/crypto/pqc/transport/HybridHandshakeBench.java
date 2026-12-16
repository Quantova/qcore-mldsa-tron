// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Quantova. Author Paul O'Neil, founder of Quantova.
package org.tron.common.crypto.pqc.transport;

import java.security.SecureRandom;

// Reproducible benchmark of the hybrid handshake. Prints per step timings, the
// full handshake cost on each side, and the exact bytes the hello carries, so the
// performance and overhead are measurable rather than asserted.
public final class HybridHandshakeBench {

  static long timeUs(Runnable r, int iters) {
    long t = System.nanoTime();
    for (int i = 0; i < iters; i++) {
      r.run();
    }
    return (System.nanoTime() - t) / iters / 1000;
  }

  public static void main(String[] a) {
    SecureRandom rng = new SecureRandom();
    int iters = 2000;

    HybridHandshake.Node bob = HybridHandshake.newNode(rng);
    byte[] xPub = bob.x25519PublicKey();
    byte[] mPub = bob.mlkemPublicKey();

    // warmup
    for (int i = 0; i < 300; i++) {
      HybridHandshake.Dial d = HybridHandshake.initiator(xPub, mPub, rng);
      HybridHandshake.responderComplete(bob, d.x25519EphemeralPublicKey, d.ciphertext);
    }

    long node = timeUs(() -> HybridHandshake.newNode(rng), 500);
    long init = timeUs(() -> HybridHandshake.initiator(xPub, mPub, rng), iters);
    HybridHandshake.Dial dial = HybridHandshake.initiator(xPub, mPub, rng);
    long resp = timeUs(
        () -> HybridHandshake.responderComplete(bob, dial.x25519EphemeralPublicKey, dial.ciphertext),
        iters);

    System.out.println("Hybrid handshake benchmark  (BouncyCastle 1.84, " + iters + " iters)");
    System.out.println();
    System.out.printf("  node key setup (X25519 + ML-KEM-768 keygen)   %5d us%n", node);
    System.out.printf("  initiator  (X25519 + encapsulate + HKDF)      %5d us%n", init);
    System.out.printf("  responder  (X25519 + decapsulate + HKDF)      %5d us%n", resp);
    System.out.printf("  full handshake both sides                     %5d us%n", init + resp);
    System.out.println();
    System.out.println("Bytes added to the HelloMessage");
    System.out.printf("  advertised  X25519 pub %dB + ML-KEM-768 pub %dB = %dB%n",
        xPub.length, mPub.length, xPub.length + mPub.length);
    System.out.printf("  dial        ephemeral X25519 pub %dB + ML-KEM ct %dB = %dB%n",
        dial.x25519EphemeralPublicKey.length, dial.ciphertext.length,
        dial.x25519EphemeralPublicKey.length + dial.ciphertext.length);
    System.out.printf("  transport secret                               %dB%n", dial.secret.length);
  }
}
