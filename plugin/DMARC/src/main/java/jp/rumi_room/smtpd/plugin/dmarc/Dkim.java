package jp.rumi_room.smtpd.plugin.dmarc;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/**
 * DKIM検証（RFC 6376）。rsa-sha256 / ed25519-sha256 に対応。
 */
public class Dkim {
	public enum Result {
		PASS, FAIL, NONE, TEMPERROR
	}

	public record VerifyResult(Result result, String domain, String selector, boolean testing, String detail) {}

	private record Header(String name, String raw) {}

	/**
	 * メールデータ内のDKIM-Signatureをすべて検証する
	 */
	public static List<VerifyResult> verify(byte[] data) {
		List<VerifyResult> out = new ArrayList<VerifyResult>();
		List<Header> header_list = parse_header_list(data);
		byte[] body = extract_body(data);

		for (Header header : header_list) {
			if (header.name().equalsIgnoreCase("DKIM-Signature") == false) continue;
			out.add(verify_one(header, header_list, body));
		}
		if (out.isEmpty()) out.add(new VerifyResult(Result.NONE, null, null, false, "no signature"));
		return out;
	}

	private static VerifyResult verify_one(Header sig_header, List<Header> header_list, byte[] body) {
		String value = unfold(sig_header.raw());
		String domain = tag(value, "d");
		String selector = tag(value, "s");
		if (domain == null || selector == null) return fail(domain, selector, false, "missing d/s");

		String algo = tag(value, "a");
		if (algo == null) algo = "rsa-sha256";
		algo = algo.toLowerCase();
		if (algo.equals("rsa-sha256") == false && algo.equals("ed25519-sha256") == false) {
			return fail(domain, selector, false, "unsupported algorithm: " + algo);
		}

		String canon = tag(value, "c");
		String header_canon = "simple";
		String body_canon = "simple";
		if (canon != null) {
			String[] part_list = canon.toLowerCase().split("/", -1);
			header_canon = part_list[0].trim();
			if (part_list.length >= 2) body_canon = part_list[1].trim();
		}

		String bh = tag(value, "bh");
		String b = tag(value, "b");
		String h = tag(value, "h");
		if (bh == null || b == null || h == null) return fail(domain, selector, false, "missing bh/b/h");

		//有効期限
		String x = tag(value, "x");
		if (x != null) {
			try {
				if (System.currentTimeMillis() / 1000 > Long.parseLong(x.trim())) return fail(domain, selector, false, "signature expired");
			} catch (NumberFormatException ex) {
				return fail(domain, selector, false, "bad x tag");
			}
		}

		//公開鍵の取得
		PublicKey key = fetch_key(selector, domain, algo);
		if (key == null) {
			if (DNS.last_lookup_error()) return new VerifyResult(Result.TEMPERROR, domain, selector, false, "key fetch error");
			return fail(domain, selector, false, "key not found or revoked");
		}
		boolean testing = is_testing_key(selector, domain);

		//本文ハッシュ
		try {
			byte[] canon_body = canonicalize_body(body, body_canon);
			String l = tag(value, "l");
			if (l != null) {
				int limit = Integer.parseInt(l.trim());
				if (limit < canon_body.length) {
					byte[] cut = new byte[limit];
					System.arraycopy(canon_body, 0, cut, 0, limit);
					canon_body = cut;
				}
			}
			byte[] hash = MessageDigest.getInstance("SHA-256").digest(canon_body);
			String computed_bh = Base64.getEncoder().encodeToString(hash);
			if (computed_bh.equals(strip_wsp(bh)) == false) return fail(domain, selector, testing, "body hash mismatch");

			//署名対象ヘッダーの組み立て
			byte[] signed_data = build_signed_data(header_list, sig_header, h, header_canon);
			byte[] signature = Base64.getDecoder().decode(strip_wsp(b));

			Signature verifier = Signature.getInstance(algo.equals("ed25519-sha256") ? "Ed25519" : "SHA256withRSA");
			verifier.initVerify(key);
			verifier.update(signed_data);
			if (verifier.verify(signature)) {
				return new VerifyResult(Result.PASS, domain, selector, testing, "ok");
			}
			//診断用: 署名対象データと生ヘッダーをそのまま残す（後で再計算して切り分けるため）
			StringBuilder raw_headers = new StringBuilder();
			for (Header header : header_list) {
				raw_headers.append(header.name()).append(":").append(header.raw()).append("\r\n");
			}
			String diag = "signature mismatch a=" + algo + " c=" + header_canon + "/" + body_canon + " h=" + h
				+ " b=" + strip_wsp(b)
				+ " sigdata_b64=" + Base64.getEncoder().encodeToString(signed_data)
				+ " headers_b64=" + Base64.getEncoder().encodeToString(raw_headers.toString().getBytes(StandardCharsets.ISO_8859_1));
			return fail(domain, selector, testing, diag);
		} catch (Exception ex) {
			return fail(domain, selector, testing, "verify error: " + ex.getClass().getSimpleName());
		}
	}

	private static VerifyResult fail(String domain, String selector, boolean testing, String detail) {
		return new VerifyResult(Result.FAIL, domain, selector, testing, detail);
	}

	private static PublicKey fetch_key(String selector, String domain, String algo) {
		List<String> txt_list = DNS.get_txt_joined(selector + "._domainkey." + domain);
		for (String txt : txt_list) {
			String p = tag(txt, "p");
			if (p == null || strip_wsp(p).isEmpty()) continue; //空のpは失効
			String k = tag(txt, "k");
			if (k == null) k = "rsa";
			k = k.toLowerCase().trim();
			try {
				byte[] spki = Base64.getDecoder().decode(strip_wsp(p));
				X509EncodedKeySpec spec = new X509EncodedKeySpec(spki);
				if (algo.equals("ed25519-sha256")) {
					if (k.equals("ed25519") == false) continue;
					return KeyFactory.getInstance("Ed25519").generatePublic(spec);
				}
				if (k.equals("rsa") == false) continue;
				return KeyFactory.getInstance("RSA").generatePublic(spec);
			} catch (Exception ex) {
				return null;
			}
		}
		return null;
	}

	private static boolean is_testing_key(String selector, String domain) {
		for (String txt : DNS.get_txt_joined(selector + "._domainkey." + domain)) {
			String t = tag(txt, "t");
			if (t != null && t.contains("y")) return true;
		}
		return false;
	}

	/**
	 * 署名対象データ（対象ヘッダー群＋b=を空にしたDKIM-Signature）を組み立てる
	 */
	static byte[] build_signed_data(List<Header> header_list, Header sig_header, String h, String header_canon) {
		StringBuilder out = new StringBuilder();
		boolean[] used = new boolean[header_list.size()];

		for (String name_raw : h.split(":", -1)) {
			String name = name_raw.trim();
			if (name.isEmpty()) continue;
			//同名ヘッダーは下から使う
			Header found = null;
			for (int i = header_list.size() - 1; i >= 0; i--) {
				if (used[i]) continue;
				if (header_list.get(i).name().equalsIgnoreCase(name)) {
					found = header_list.get(i);
					used[i] = true;
					break;
				}
			}
			if (found == null) {
				//存在しないヘッダーはnull文字列として扱う（RFC 6376 5.4: 名前・コロンを含め何も足さない）
				continue;
			} else {
				out.append(canonicalize_header(found.name(), found.raw(), header_canon));
			}
		}

		//DKIM-Signature自身（b=の値を空にする。末尾CRLFなし）
		String sig_value = empty_b_value(sig_header.raw());
		String canon_sig = canonicalize_header(sig_header.name(), sig_value, header_canon);
		if (canon_sig.endsWith("\r\n")) canon_sig = canon_sig.substring(0, canon_sig.length() - 2);
		out.append(canon_sig);

		return out.toString().getBytes(StandardCharsets.ISO_8859_1);
	}

	static String empty_b_value(String raw_value) {
		//b=タグの値だけを消す（タグ区切りは;）
		StringBuilder out = new StringBuilder();
		int i = 0;
		while (i < raw_value.length()) {
			int semi = raw_value.indexOf(';', i);
			int end = semi < 0 ? raw_value.length() : semi;
			String part = raw_value.substring(i, end);
			String trimmed = part.trim();
			if (trimmed.startsWith("b=") || trimmed.startsWith("b =")) {
				int eq = part.indexOf('=');
				out.append(part.substring(0, eq + 1));
			} else {
				out.append(part);
			}
			if (semi >= 0) out.append(';');
			i = end + 1;
		}
		return out.toString();
	}

	static String canonicalize_header(String name, String raw_value, String canon) {
		if (canon.equals("relaxed")) {
			String value = unfold(raw_value);
			value = value.replaceAll("[ \\t]+", " ").trim();
			return name.toLowerCase() + ":" + value + "\r\n";
		}
		//simple: そのまま
		return name + ":" + raw_value + "\r\n";
	}

	static byte[] canonicalize_body(byte[] body, String canon) {
		String text = new String(body, StandardCharsets.ISO_8859_1);
		text = text.replace("\r\n", "\n").replace("\r", "\n");

		String[] line_list = text.split("\n", -1);
		List<String> out_line_list = new ArrayList<String>();
		for (String line : line_list) {
			if (canon.equals("relaxed")) {
				line = line.replaceAll("[ \\t]+", " ");
				line = line.replaceAll("[ \\t]+$", "");
			}
			out_line_list.add(line);
		}
		//末尾の空行を落とす
		while (out_line_list.isEmpty() == false && out_line_list.get(out_line_list.size() - 1).isEmpty()) {
			out_line_list.remove(out_line_list.size() - 1);
		}

		if (out_line_list.isEmpty()) {
			return canon.equals("relaxed") ? new byte[0] : "\r\n".getBytes(StandardCharsets.ISO_8859_1);
		}
		String joined = String.join("\r\n", out_line_list) + "\r\n";
		return joined.getBytes(StandardCharsets.ISO_8859_1);
	}

	static List<Header> parse_header_list(byte[] data) {
		String text = new String(data, StandardCharsets.ISO_8859_1);
		int split = header_body_split(text);
		String head = split < 0 ? text : text.substring(0, split);

		List<Header> out = new ArrayList<Header>();
		String[] line_list = head.replace("\r\n", "\n").replace("\r", "\n").split("\n", -1);
		String current_name = null;
		StringBuilder current_value = null;
		for (String line : line_list) {
			if (line.isEmpty()) break;
			if ((line.startsWith(" ") || line.startsWith("\t")) && current_name != null) {
				current_value.append("\r\n").append(line);
				continue;
			}
			if (current_name != null) out.add(new Header(current_name, current_value.toString()));
			int colon = line.indexOf(':');
			if (colon < 0) {
				current_name = null;
				current_value = null;
				continue;
			}
			current_name = line.substring(0, colon);
			current_value = new StringBuilder(line.substring(colon + 1));
		}
		if (current_name != null) out.add(new Header(current_name, current_value.toString()));
		return out;
	}

	static byte[] extract_body(byte[] data) {
		String text = new String(data, StandardCharsets.ISO_8859_1);
		int split = header_body_split(text);
		if (split < 0) return new byte[0];
		int body_start = split;
		//区切りの空行（CRLFCRLFまたはLFLF）を飛ばす
		if (text.startsWith("\r\n\r\n", split)) body_start = split + 4;
		else if (text.startsWith("\n\n", split)) body_start = split + 2;
		else if (text.startsWith("\r\n\n", split)) body_start = split + 3;
		else if (text.startsWith("\n\r\n", split)) body_start = split + 3;
		return text.substring(body_start).getBytes(StandardCharsets.ISO_8859_1);
	}

	private static int header_body_split(String text) {
		int crlf = text.indexOf("\r\n\r\n");
		int lf = text.indexOf("\n\n");
		if (crlf < 0) return lf;
		if (lf < 0) return crlf;
		return Math.min(crlf, lf);
	}

	static String unfold(String raw) {
		return raw.replace("\r\n", "").replace("\n", "");
	}

	/**
	 * タグリスト（name=value; ...）から値を取る
	 */
	static String tag(String value, String name) {
		for (String part : value.split(";", -1)) {
			String trimmed = part.trim();
			int eq = trimmed.indexOf('=');
			if (eq < 0) continue;
			if (trimmed.substring(0, eq).trim().equalsIgnoreCase(name)) {
				return trimmed.substring(eq + 1).trim();
			}
		}
		return null;
	}

	static String strip_wsp(String text) {
		return text.replaceAll("[ \\t\\r\\n]+", "");
	}
}
