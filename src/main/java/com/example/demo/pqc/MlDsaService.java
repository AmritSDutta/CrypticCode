package com.example.demo.pqc;

import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;

/**
 * ML-DSA (FIPS 204) digital signatures through the BouncyCastle provider.
 * Only the owner of the private key can sign, anyone with the public key can verify.
 */
public class MlDsaService {

	private static final String ALGO = "ML-DSA";
	private static final String PROVIDER = "BC";

	private MlDsaService() {
	}

	public static MlDsaService getInstance() {
		Security.insertProviderAt(new BouncyCastleProvider(), Security.getProviders().length + 1);
		return new MlDsaService();
	}

	public KeyPair generateKeyPair() throws GeneralSecurityException {
		KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(ALGO, PROVIDER);
		keyPairGenerator.initialize(MLDSAParameterSpec.ml_dsa_65);
		return keyPairGenerator.generateKeyPair();
	}

	public byte[] sign(PrivateKey privateKey, byte[] payload) throws GeneralSecurityException {
		Signature signer = Signature.getInstance(ALGO, PROVIDER);
		signer.initSign(privateKey);
		signer.update(payload);
		return signer.sign();
	}

	public boolean verify(PublicKey publicKey, byte[] payload, byte[] signature)
			throws GeneralSecurityException {
		Signature verifier = Signature.getInstance(ALGO, PROVIDER);
		verifier.initVerify(publicKey);
		verifier.update(payload);
		return verifier.verify(signature);
	}
}
