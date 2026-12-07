package jp.rumi_room.smtpd.core;

import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.security.*;
import java.security.cert.*;
import java.security.spec.*;
import java.util.*;

import javax.net.ssl.*;

/**
 * TLSまわり（PEM形式の証明書チェーンと秘密鍵を読む。Let's Encryptのfullchain.pem/privkey.pemがそのまま使える）
 */
public class TlsUtil {
	public enum Mode {
		PLAIN, TLS, STARTTLS
	}

	public static Mode parse_mode(String text) {
		if (text == null) return Mode.PLAIN;
		String upper = text.trim().toUpperCase();
		if (upper.equals("") || upper.equals("NONE")) return Mode.PLAIN;
		if (upper.equals("TLS")) return Mode.TLS;
		if (upper.equals("STARTTLS")) return Mode.STARTTLS;
		System.err.println("Config.ini の TLS の値が不正です: " + text + "（TLS / STARTTLS / 空 のどれか）");
		System.exit(1);
		return Mode.PLAIN;
	}

	/**
	 * PEM証明書チェーンとPEM秘密鍵（PKCS#8）からSSLContextを作る
	 */
	public static SSLContext load_context(String cert_path, String key_path) {
		try {
			CertificateFactory factory = CertificateFactory.getInstance("X.509");
			List<java.security.cert.Certificate> chain = new ArrayList<>();
			try (InputStream in = Files.newInputStream(Path.of(cert_path))) {
				for (java.security.cert.Certificate cert : factory.generateCertificates(in)) {
					chain.add(cert);
				}
			}
			if (chain.isEmpty()) {
				System.err.println("証明書が読めません: " + cert_path);
				System.exit(1);
			}

			PrivateKey key = load_private_key(Path.of(key_path));

			KeyStore store = KeyStore.getInstance("PKCS12");
			store.load(null, null);
			store.setKeyEntry("rumismtpd", key, new char[0], chain.toArray(new java.security.cert.Certificate[0]));

			KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
			kmf.init(store, new char[0]);

			SSLContext context = SSLContext.getInstance("TLS");
			context.init(kmf.getKeyManagers(), null, null);
			return context;
		} catch (java.nio.file.NoSuchFileException ex) {
			System.err.println("TLS証明書ファイルが見つかりません: " + ex.getFile());
			System.exit(1);
			return null;
		} catch (java.nio.file.AccessDeniedException ex) {
			System.err.println("TLS証明書ファイルが読めません（権限不足）: " + ex.getFile());
			System.exit(1);
			return null;
		} catch (Exception ex) {
			System.err.println("TLS証明書の読み込みに失敗: " + ex.getMessage());
			System.exit(1);
			return null;
		}
	}

	private static PrivateKey load_private_key(Path path) throws Exception {
		String pem = Files.readString(path);
		String base64 = pem
			.replace("-----BEGIN PRIVATE KEY-----", "")
			.replace("-----END PRIVATE KEY-----", "")
			.replaceAll("\\s", "");
		byte[] der = Base64.getDecoder().decode(base64);
		PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(der);
		//鍵の種類は順に試す（RSA→EC→Ed25519）
		for (String algo : new String[] { "RSA", "EC", "Ed25519" }) {
			try {
				return KeyFactory.getInstance(algo).generatePrivate(spec);
			} catch (InvalidKeySpecException ex) {
				//次の種類を試す
			}
		}
		System.err.println("秘密鍵の形式が読めません（PKCS#8のPEMが必要）: " + path);
		System.exit(1);
		return null;
	}

	/**
	 * 待ち受けソケットを作る（hostが空なら全インターフェース、TLSモードなら最初からTLS）
	 */
	public static ServerSocket server_socket(int port, String host, Mode mode, SSLContext context) throws IOException {
		InetAddress address = (host == null || host.equals("")) ? null : InetAddress.getByName(host);
		if (mode == Mode.TLS) {
			return context.getServerSocketFactory().createServerSocket(port, 50, address);
		}
		return new ServerSocket(port, 50, address);
	}

	/**
	 * STARTTLSで平文ソケットをTLSへ切り替える
	 */
	public static Socket upgrade(Socket socket, SSLContext context) throws IOException {
		SSLSocket ssl = (SSLSocket)context.getSocketFactory().createSocket(socket, null, socket.getPort(), true);
		ssl.setUseClientMode(false);
		ssl.startHandshake();
		return ssl;
	}
}
