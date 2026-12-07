package com.example.billing;

import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.mlkem.MLKEMParameters;

/** Sets up the encrypted channel to the payment provider. */
public final class Channel {
    public KeyAgreement agreement() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        return KeyAgreement.getInstance("ECDH");
    }

    public Cipher keyTransport() throws Exception {
        return Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
    }

    public Cipher payload() throws Exception {
        return Cipher.getInstance("AES/GCM/NoPadding");
    }

    public byte[] thumbprint(byte[] certificate) throws Exception {
        return MessageDigest.getInstance("SHA-1").digest(certificate);
    }

    public MLKEMKeyGenerationParameters pilot() {
        return new MLKEMKeyGenerationParameters(new java.security.SecureRandom(), MLKEMParameters.ml_kem_768);
    }
}
