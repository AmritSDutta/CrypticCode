package com.example.demo.pqc;

import org.bouncycastle.jcajce.spec.MLKEMParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import javax.crypto.KEM;
import javax.crypto.SecretKey;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;

/**
 * ML-KEM (FIPS 203) key encapsulation through the BouncyCastle provider.
 * Two parties end up with the same shared secret without ever transmitting it.
 */
public class MlKemService {

	private static final String ALGO = "ML-KEM";
	private static final String PROVIDER = "BC";

	private MlKemService() {
	}

	public static MlKemService getInstance() {
		Security.insertProviderAt(new BouncyCastleProvider(), Security.getProviders().length + 1);
		return new MlKemService();
	}

	public KeyPair generateKeyPair() throws GeneralSecurityException {
		KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(ALGO, PROVIDER);
		keyPairGenerator.initialize(MLKEMParameterSpec.ml_kem_768);
		return keyPairGenerator.generateKeyPair();
	}

	/** Sender side: wraps a fresh shared secret for the receiver's public key. */
	public KEM.Encapsulated encapsulate(PublicKey receiverPublic) throws GeneralSecurityException {
		KEM kem = KEM.getInstance(ALGO, PROVIDER);
		return kem.newEncapsulator(receiverPublic).encapsulate();
	}

	/** Receiver side: recovers the shared secret from the encapsulation with the private key. */
	public SecretKey decapsulate(PrivateKey receiverPrivate, byte[] encapsulation)
			throws GeneralSecurityException {
		KEM kem = KEM.getInstance(ALGO, PROVIDER);
		return kem.newDecapsulator(receiverPrivate).decapsulate(encapsulation);
	}
}
