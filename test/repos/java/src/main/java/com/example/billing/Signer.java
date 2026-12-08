package com.example.billing;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;

/** Signs invoices before they are sent to the tax authority. */
public final class Signer {
    public KeyPair newKeyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        return generator.generateKeyPair();
    }

    public byte[] sign(PrivateKey key, byte[] invoice) throws Exception {
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(key);
        signature.update(invoice);
        return signature.sign();
    }

    public byte[] receipt(PrivateKey key, byte[] invoice) throws Exception {
        Signature signature = Signature.getInstance("SHA256withECDSA");
        signature.initSign(key);
        signature.update(invoice);
        return signature.sign();
    }

    /** The legacy archive is indexed by MD5. */
    public byte[] archiveIndex(byte[] invoice) throws Exception {
        return MessageDigest.getInstance("MD5").digest(invoice);
    }
}
