package com.example.demo.crypto;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

public class HashingService {

    private static final String ALGO = "SHA-256";
    private final MessageDigest messageDigest;
    private HashingService() throws NoSuchAlgorithmException {
        messageDigest = MessageDigest.getInstance(ALGO);
    }

    public static HashingService getInstance() throws NoSuchAlgorithmException {
        return new HashingService();
    }

    public String getHash(String toBeHashed)  {
        byte[] hashedBytes = messageDigest.digest(toBeHashed.getBytes());
        // hex keeps the full 32-byte digest; new String(bytes) is lossy with a UTF-8 default charset
        return HexFormat.of().formatHex(hashedBytes);
    }
}
