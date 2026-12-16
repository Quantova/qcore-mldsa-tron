// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Quantova. Author Paul O'Neil, founder of Quantova.
package org.tron.common.crypto.pqc.transport;

// Known-answer check: the combiner must reproduce a secret pinned by an
// independent RFC 5869 HKDF implementation, proving cross-implementation
// agreement with the published Python reference.
public final class HybridHandshakeKat {
  static byte[] fill(int b, int n) { byte[] a = new byte[n]; java.util.Arrays.fill(a, (byte) b); return a; }
  static String hex(byte[] b) { StringBuilder s = new StringBuilder(); for (byte x : b) s.append(String.format("%02x", x)); return s.toString(); }

  public static void main(String[] a) {
    byte[] ssX = fill(0x11, 32);
    byte[] ssPq = fill(0x22, 32);
    byte[] transcript = HybridHandshake.transcript(fill(0xAA, 32), fill(0xBB, 32), fill(0xCC, 1184), fill(0xDD, 1088));
    String expected = "c30fb7733586a0aa026ab49aa0baea18d535eff8e2322e1aadac2521af15d979";
    String got = hex(HybridHandshake.combine(ssX, ssPq, transcript));
    System.out.println("expected " + expected);
    System.out.println("got      " + got);
    if (got.equals(expected)) {
      System.out.println("KAT ok  BC combiner matches the independent RFC 5869 reference");
      System.exit(0);
    }
    System.out.println("KAT FAIL");
    System.exit(1);
  }
}
