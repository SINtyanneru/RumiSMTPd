package jp.rumi_room.smtpd.plugin.dmarc;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/**
 * DKIM署名（relaxed/relaxed）。鍵はPKCS8（PEM可）。
 */
public class DkimSigner {
	private final String domain;
	private final String selector;
	private final PrivateKey key;
	private final String algo;

	public DkimSigner(String domain, String selector, PrivateKey key) {
		this.domain = domain;
		this.selector = selector;
		this.key = key;
		String key_algo = key.getAlgorithm();
		this.algo = (key_algo.equalsIgnoreCase("Ed25519") || key_algo.equalsIgnoreCase("EdDSA")) ? "ed25519-sha256" : "rsa-sha256";
	}

	public String domain() {
		return domain;
	}

	public String selector() {
		return selector;
	}

	public String algo() {
		return algo;
	}

	/**
	 * 鍵ファイル（PEMまたはbase64のPKCS8）を読む
	 */
	public static PrivateKey load_key(Path path) throws Exception {
		String text = Files.readString(path);
		String base64 = text
			.replaceAll("-----BEGIN [^-]+-----", "")
			.replaceAll("-----END [^-]+-----", "")
			.replaceAll("\\s+", "");
		byte[] der = Base64.getDecoder().decode(base64);
		PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(der);
		try {
			return KeyFactory.getInstance("RSA").generatePrivate(spec);
		} catch (Exception ex) {
			return KeyFactory.getInstance("Ed25519").generatePrivate(spec);
		}
	}

	/**
	 * メールデータへDKIM-Signatureを付けて返す
	 */
	public byte[] sign(byte[] data) throws Exception {
		List<String> header_name_list = new ArrayList<String>();
		//署名対象にするヘッダー（存在するものだけ。Fromは必須）
		String[] candidate_list = { "From", "To", "Subject", "Date", "Message-ID", "MIME-Version", "Content-Type", "Reply-To", "Cc" };
		String head_text = new String(data, StandardCharsets.ISO_8859_1);
		//ヘッダー部だけを見る（本文中の行に誤爆しない。巨大メールでの全量変換も避ける）
		int head_end = head_text.indexOf("\r\n\r\n");
		if (head_end < 0) head_end = head_text.indexOf("\n\n");
		if (head_end >= 0) head_text = head_text.substring(0, head_end);
		for (String name : candidate_list) {
			if (has_header(head_text, name)) header_name_list.add(name.toLowerCase());
		}
		if (header_name_list.contains("from") == false) {
			//Fromの無いメールに有効なDKIM署名は付けられない（黙って無署名にもしない）
			throw new IllegalStateException("From header missing");
		}
		//Fromを二重に挙げてoversigningする（後からFromを足す改竄で署名が壊れるようにする）
		header_name_list.add(0, "from");

		byte[] body = Dkim.extract_body(data);
		byte[] canon_body = Dkim.canonicalize_body(body, "relaxed");
		String bh = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(canon_body));

		long t = System.currentTimeMillis() / 1000;
		String sig_value = " v=1; a=" + algo + "; c=relaxed/relaxed; d=" + domain + "; s=" + selector + "; t=" + t + ";\r\n\th=" + String.join(":", header_name_list) + ";\r\n\tbh=" + bh + ";\r\n\tb=";

		//署名対象データの組み立て（検証側と同じ手順）
		List<Object> header_list = parse_header_objects(data);
		byte[] signed_data = build_signed_data(header_list, sig_value, header_name_list);

		Signature signer = Signature.getInstance(algo.equals("ed25519-sha256") ? "Ed25519" : "SHA256withRSA");
		signer.initSign(key);
		signer.update(signed_data);
		String b = Base64.getEncoder().encodeToString(signer.sign());

		String header = "DKIM-Signature:" + sig_value + fold_base64(b) + "\r\n";
		byte[] header_bytes = header.getBytes(StandardCharsets.ISO_8859_1);
		byte[] out = new byte[header_bytes.length + data.length];
		System.arraycopy(header_bytes, 0, out, 0, header_bytes.length);
		System.arraycopy(data, 0, out, header_bytes.length, data.length);
		return out;
	}

	private boolean has_header(String head_text, String name) {
		String lower = head_text.toLowerCase();
		String needle = "\n" + name.toLowerCase() + ":";
		return lower.startsWith(name.toLowerCase() + ":") || lower.contains(needle);
	}

	//Dkim.Headerはprivateなので、署名側は自前でパースする（名前と生値の組）
	private List<Object> parse_header_objects(byte[] data) {
		String text = new String(data, StandardCharsets.ISO_8859_1);
		int split = text.indexOf("\r\n\r\n");
		if (split < 0) split = text.indexOf("\n\n");
		String head = split < 0 ? text : text.substring(0, split);

		List<Object> out = new ArrayList<Object>();
		String[] line_list = head.replace("\r\n", "\n").replace("\r", "\n").split("\n", -1);
		String current_name = null;
		StringBuilder current_value = null;
		for (String line : line_list) {
			if (line.isEmpty()) break;
			if ((line.startsWith(" ") || line.startsWith("\t")) && current_name != null) {
				current_value.append("\r\n").append(line);
				continue;
			}
			if (current_name != null) out.add(new String[] { current_name, current_value.toString() });
			int colon = line.indexOf(':');
			if (colon < 0) {
				current_name = null;
				current_value = null;
				continue;
			}
			current_name = line.substring(0, colon);
			current_value = new StringBuilder(line.substring(colon + 1));
		}
		if (current_name != null) out.add(new String[] { current_name, current_value.toString() });
		return out;
	}

	private byte[] build_signed_data(List<Object> header_list, String sig_value, List<String> header_name_list) {
		StringBuilder out = new StringBuilder();
		boolean[] used = new boolean[header_list.size()];
		for (String name : header_name_list) {
			String[] found = null;
			for (int i = header_list.size() - 1; i >= 0; i--) {
				if (used[i]) continue;
				String[] pair = (String[]) header_list.get(i);
				if (pair[0].equalsIgnoreCase(name)) {
					found = pair;
					used[i] = true;
					break;
				}
			}
			if (found == null) {
				//存在しないヘッダーはnull文字列として扱う（RFC 6376 5.4: 何も足さない）
				continue;
			} else {
				out.append(Dkim.canonicalize_header(found[0], found[1], "relaxed"));
			}
		}
		String canon_sig = Dkim.canonicalize_header("DKIM-Signature", sig_value, "relaxed");
		if (canon_sig.endsWith("\r\n")) canon_sig = canon_sig.substring(0, canon_sig.length() - 2);
		out.append(canon_sig);
		return out.toString().getBytes(StandardCharsets.ISO_8859_1);
	}

	private String fold_base64(String b) {
		StringBuilder out = new StringBuilder();
		for (int i = 0; i < b.length(); i += 64) {
			if (i > 0) out.append("\r\n\t");
			out.append(b.substring(i, Math.min(i + 64, b.length())));
		}
		return out.toString();
	}
}
