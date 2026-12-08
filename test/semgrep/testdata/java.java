// Annotated cases for rules/semgrep/java.yaml.
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters;
import org.bouncycastle.pqc.crypto.mldsa.MLDSAParameters;

class Sample {
    void keys() throws Exception {
        // ruleid: cryptomap.java.keypairgen-rsa
        KeyPairGenerator.getInstance("RSA");
        // ruleid: cryptomap.java.keypairgen-rsa
        KeyPairGenerator.getInstance("RSA", "BC");
        // ruleid: cryptomap.java.keypairgen-ec
        KeyPairGenerator.getInstance("EC");
        // ruleid: cryptomap.java.keypairgen-dsa
        KeyPairGenerator.getInstance("DSA");
        // ruleid: cryptomap.java.keypairgen-dh
        KeyPairGenerator.getInstance("DH");
        // ruleid: cryptomap.java.keypairgen-dh
        KeyPairGenerator.getInstance("DiffieHellman");
        // ok: cryptomap.java.keypairgen-rsa, cryptomap.java.keypairgen-ec
        KeyPairGenerator.getInstance(name());
    }

    void use() throws Exception {
        // ruleid: cryptomap.java.cipher-rsa
        Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        // ruleid: cryptomap.java.cipher-rsa
        Cipher.getInstance("RSA");
        // ok: cryptomap.java.cipher-rsa, cryptomap.java.des, cryptomap.java.3des
        Cipher.getInstance("AES/GCM/NoPadding");
        // ruleid: cryptomap.java.signature-rsa
        Signature.getInstance("SHA256withRSA");
        // ruleid: cryptomap.java.signature-rsa
        Signature.getInstance("SHA256withRSA/PSS");
        // ruleid: cryptomap.java.signature-rsa
        Signature.getInstance("RSASSA-PSS");
        // ruleid: cryptomap.java.signature-ecdsa
        Signature.getInstance("SHA256withECDSA");
        // ruleid: cryptomap.java.signature-ecdsa
        Signature.getInstance("SHA384withECDSAinP1363Format");
        // ruleid: cryptomap.java.signature-dsa
        Signature.getInstance("SHA256withDSA");
        // ok: cryptomap.java.signature-dsa, cryptomap.java.signature-rsa, cryptomap.java.signature-ecdsa
        Signature.getInstance("Ed25519");
        // ruleid: cryptomap.java.keyagreement-ecdh
        KeyAgreement.getInstance("ECDH");
        // ruleid: cryptomap.java.keyagreement-dh
        KeyAgreement.getInstance("DH");
        // ok: cryptomap.java.keyagreement-dh, cryptomap.java.keyagreement-ecdh
        KeyAgreement.getInstance("X25519");
    }

    void broken() throws Exception {
        // ruleid: cryptomap.java.md5
        MessageDigest.getInstance("MD5");
        // ruleid: cryptomap.java.sha1
        MessageDigest.getInstance("SHA-1");
        // ruleid: cryptomap.java.sha1
        MessageDigest.getInstance("SHA1");
        // ok: cryptomap.java.sha1, cryptomap.java.md5
        MessageDigest.getInstance("SHA-256");
        // ruleid: cryptomap.java.des
        Cipher.getInstance("DES/CBC/PKCS5Padding");
        // ruleid: cryptomap.java.3des
        Cipher.getInstance("DESede/CBC/PKCS5Padding");
    }

    void postQuantum() throws Exception {
        // ruleid: cryptomap.java.mlkem512
        Object a = MLKEMParameters.ml_kem_512;
        // ruleid: cryptomap.java.mlkem768
        Object b = MLKEMParameters.ml_kem_768;
        // ruleid: cryptomap.java.mlkem1024
        KeyPairGenerator.getInstance("ML-KEM-1024", "BC");
        // ruleid: cryptomap.java.mldsa44
        Object c = MLDSAParameters.ml_dsa_44;
        // ruleid: cryptomap.java.mldsa65
        Object d = MLDSAParameters.ml_dsa_65;
        // ruleid: cryptomap.java.mldsa87
        Signature.getInstance("ML-DSA-87", "BC");
    }

    String name() { return "RSA"; }
}
