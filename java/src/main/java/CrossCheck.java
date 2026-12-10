import java.nio.file.*;
import java.util.*;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAPublicKeyParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSASigner;

// Verify the QCore TIP-899 ML-DSA-44 vectors under the exact BouncyCastle java-tron ships.
// The vectors were produced by OpenSSL, so agreement here is cross implementation interop.
public class CrossCheck {
    static byte[] hex(String s) {
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++)
            b[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return b;
    }

    public static void main(String[] args) throws Exception {
        List<String> lines = Files.readAllLines(Paths.get("vectors.tsv"));
        int pass = 0, fail = 0, posOk = 0, negReject = 0;
        for (String line : lines) {
            if (line.isBlank()) continue;
            String[] f = line.split("\t");
            String expected = f[0];
            MLDSAPublicKeyParameters pub =
                new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_44, hex(f[1]));
            MLDSASigner signer = new MLDSASigner();
            signer.init(false, pub);
            byte[] msg = hex(f[2]);
            signer.update(msg, 0, msg.length);
            boolean verified = signer.verifySignature(hex(f[3]));
            boolean wanted = expected.equals("valid");
            if (verified == wanted) {
                pass++;
                if (wanted) posOk++; else negReject++;
            } else {
                fail++;
                System.out.println("MISMATCH expected=" + expected + " verified=" + verified);
            }
        }
        System.out.println("BouncyCastle 1.84 cross check: pass=" + pass + " fail=" + fail
            + " (positives verified=" + posOk + ", negatives rejected=" + negReject + ")");
        if (fail != 0) System.exit(1);
        System.out.println("OPENSSL VECTORS VERIFY UNDER JAVA-TRON BOUNCYCASTLE");
    }
}
