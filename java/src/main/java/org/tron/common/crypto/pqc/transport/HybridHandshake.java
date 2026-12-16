// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Quantova. Author Paul O'Neil, founder of Quantova.
package org.tron.common.crypto.pqc.transport;

import java.io.ByteArrayOutputStream;
import java.security.SecureRandom;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.agreement.X25519Agreement;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.kems.MLKEMGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PublicKeyParameters;

/**
 * Hybrid node handshake. X25519 and ML-KEM-768 together, combined so the
 * transport secret holds unless both break. TIP-899 follow up, reference only,
 * does not touch the live net layer. Same secret as the Python reference in
 * Quantova/qcore-mldsa-tron.
 *
 * Author Paul O'Neil, founder of Quantova.
 */
public final class HybridHandshake {

  /** HKDF info label, bound ahead of the transcript. Must match every peer. */
  public static final byte[] LABEL =
      "QCore TRON p2p hybrid handshake v1".getBytes();

  public static final int SECRET_LENGTH = 32;
  public static final int X25519_PUBLIC_KEY_LENGTH = 32;
  public static final int MLKEM768_PUBLIC_KEY_LENGTH = 1184;
  public static final int MLKEM768_CIPHERTEXT_LENGTH = 1088;

  private HybridHandshake() {
  }

  /** A node's static handshake material, its X25519 key and its ML-KEM-768 key. */
  public static final class Node {

    final X25519PrivateKeyParameters x25519Priv;
    final byte[] x25519Pub;
    final MLKEMPrivateKeyParameters mlkemPriv;
    final byte[] mlkemPub;

    Node(X25519PrivateKeyParameters x25519Priv, byte[] x25519Pub,
        MLKEMPrivateKeyParameters mlkemPriv, byte[] mlkemPub) {
      this.x25519Priv = x25519Priv;
      this.x25519Pub = x25519Pub;
      this.mlkemPriv = mlkemPriv;
      this.mlkemPub = mlkemPub;
    }

    public byte[] x25519PublicKey() {
      return x25519Pub.clone();
    }

    public byte[] mlkemPublicKey() {
      return mlkemPub.clone();
    }
  }

  /** The dialling node's message plus the secret it derives. */
  public static final class Dial {

    public final byte[] x25519EphemeralPublicKey;
    public final byte[] ciphertext;
    public final byte[] secret;

    Dial(byte[] x25519EphemeralPublicKey, byte[] ciphertext, byte[] secret) {
      this.x25519EphemeralPublicKey = x25519EphemeralPublicKey;
      this.ciphertext = ciphertext;
      this.secret = secret;
    }
  }

  /** Generate a node's static X25519 and ML-KEM-768 keys. */
  public static Node newNode(SecureRandom random) {
    X25519PrivateKeyParameters x = new X25519PrivateKeyParameters(random);
    byte[] xPub = x.generatePublicKey().getEncoded();

    MLKEMKeyPairGenerator kpg = new MLKEMKeyPairGenerator();
    kpg.init(new MLKEMKeyGenerationParameters(random, MLKEMParameters.ml_kem_768));
    org.bouncycastle.crypto.AsymmetricCipherKeyPair kp = kpg.generateKeyPair();
    MLKEMPublicKeyParameters mlkemPub = (MLKEMPublicKeyParameters) kp.getPublic();
    MLKEMPrivateKeyParameters mlkemPriv = (MLKEMPrivateKeyParameters) kp.getPrivate();
    return new Node(x, xPub, mlkemPriv, mlkemPub.getEncoded());
  }

  /** Dial a responder. X25519 to its static key, ML-KEM encapsulation, then combine. */
  public static Dial initiator(byte[] responderX25519Pub, byte[] responderMlkemPub,
      SecureRandom random) {
    if (responderX25519Pub == null || responderX25519Pub.length != X25519_PUBLIC_KEY_LENGTH) {
      throw new IllegalArgumentException("responder X25519 public key length must be "
          + X25519_PUBLIC_KEY_LENGTH);
    }
    if (responderMlkemPub == null || responderMlkemPub.length != MLKEM768_PUBLIC_KEY_LENGTH) {
      throw new IllegalArgumentException("responder ML-KEM-768 public key length must be "
          + MLKEM768_PUBLIC_KEY_LENGTH);
    }
    X25519PrivateKeyParameters eph = new X25519PrivateKeyParameters(random);
    byte[] ephPub = eph.generatePublicKey().getEncoded();
    byte[] ssX = x25519(eph, new X25519PublicKeyParameters(responderX25519Pub, 0));

    MLKEMGenerator gen = new MLKEMGenerator(random);
    SecretWithEncapsulation enc = gen.generateEncapsulated(
        new MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, responderMlkemPub));
    byte[] ct = enc.getEncapsulation();
    byte[] ssPq = enc.getSecret();

    byte[] transcript = transcript(responderX25519Pub, ephPub, responderMlkemPub, ct);
    byte[] secret = combine(ssX, ssPq, transcript);
    return new Dial(ephPub, ct, secret);
  }

  /** The accepting node derives the same secret from the dial message. */
  public static byte[] responderComplete(Node node, byte[] x25519EphemeralPub, byte[] ciphertext) {
    if (x25519EphemeralPub == null || x25519EphemeralPub.length != X25519_PUBLIC_KEY_LENGTH) {
      throw new IllegalArgumentException("ephemeral X25519 public key length must be "
          + X25519_PUBLIC_KEY_LENGTH);
    }
    if (ciphertext == null || ciphertext.length != MLKEM768_CIPHERTEXT_LENGTH) {
      throw new IllegalArgumentException("ML-KEM-768 ciphertext length must be "
          + MLKEM768_CIPHERTEXT_LENGTH);
    }
    byte[] ssX = x25519(node.x25519Priv, new X25519PublicKeyParameters(x25519EphemeralPub, 0));
    byte[] ssPq = new MLKEMExtractor(node.mlkemPriv).extractSecret(ciphertext);
    byte[] transcript = transcript(node.x25519Pub, x25519EphemeralPub, node.mlkemPub, ciphertext);
    return combine(ssX, ssPq, transcript);
  }

  /** transcript = Xr_pub || Xe_pub || Mr || ct. Binds both public values and the ciphertext. */
  static byte[] transcript(byte[] responderX25519Pub, byte[] ephPub, byte[] responderMlkemPub,
      byte[] ciphertext) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.writeBytes(responderX25519Pub);
    out.writeBytes(ephPub);
    out.writeBytes(responderMlkemPub);
    out.writeBytes(ciphertext);
    return out.toByteArray();
  }

  /** HKDF-SHA256 over ss_x || ss_pq, with the label and transcript as the info. */
  public static byte[] combine(byte[] ssClassical, byte[] ssPq, byte[] transcript) {
    byte[] ikm = new byte[ssClassical.length + ssPq.length];
    System.arraycopy(ssClassical, 0, ikm, 0, ssClassical.length);
    System.arraycopy(ssPq, 0, ikm, ssClassical.length, ssPq.length);

    byte[] info = new byte[LABEL.length + transcript.length];
    System.arraycopy(LABEL, 0, info, 0, LABEL.length);
    System.arraycopy(transcript, 0, info, LABEL.length, transcript.length);

    HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA256Digest());
    hkdf.init(new HKDFParameters(ikm, null, info));
    byte[] secret = new byte[SECRET_LENGTH];
    hkdf.generateBytes(secret, 0, SECRET_LENGTH);
    return secret;
  }

  private static byte[] x25519(X25519PrivateKeyParameters priv, X25519PublicKeyParameters pub) {
    X25519Agreement agreement = new X25519Agreement();
    agreement.init(priv);
    byte[] ss = new byte[agreement.getAgreementSize()];
    agreement.calculateAgreement(pub, ss, 0);
    return ss;
  }
}
