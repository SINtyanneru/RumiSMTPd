package jp.rumi_room.smtpd.plugin.dmarc;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.util.Base64;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import jp.rumi_room.smtpd.api.MailSigner;
import jp.rumi_room.smtpd.api.PluginEntryPoint;
import jp.rumi_room.smtpd.api.SMTPd;
import jp.rumi_room.smtpd.api.Event.SMTPEventListener;
import jp.rumi_room.smtpd.api.Event.EventType.SMTPDataEndEvent;
import jp.rumi_room.smtpd.api.Event.EventType.SMTPDisconnectEvent;
import jp.rumi_room.smtpd.api.Event.EventType.SMTPMailFromEvent;

public class Main implements PluginEntryPoint{
	private final static String ID = "DMARC";

	//SPF結果をセッションごとに覚えて、DMARC段（DATA終端）で使う
	private final Map<String, Spf.Outcome> spf_by_session = new ConcurrentHashMap<String, Spf.Outcome>();

	public Spf.Outcome spf_outcome(String session_id) {
		return spf_by_session.get(session_id);
	}

	/**
	 * Authentication-Resultsを刻む（自ホスト名の既存刻印は剥がす）
	 */
	private void stamp(SMTPDataEndEvent e, Spf.Outcome spf, java.util.List<Dkim.VerifyResult> dkim_list, String dmarc_result, String from_domain) {
		String host = SMTPd.server_hostname();
		StringBuilder ar = new StringBuilder();
		ar.append("Authentication-Results: ").append(host);
		ar.append("; dmarc=").append(dmarc_result);
		if (from_domain != null) ar.append(" header.from=").append(from_domain);
		if (spf != null) {
			ar.append("; spf=").append(spf.result().name().toLowerCase()).append(" smtp.mailfrom=").append(e.mail_from.isEmpty() ? spf.domain() : e.mail_from);
		}
		boolean dkim_any = false;
		for (Dkim.VerifyResult dkim : dkim_list) {
			if (dkim.result() == Dkim.Result.NONE) continue;
			dkim_any = true;
			ar.append("; dkim=").append(dkim.result().name().toLowerCase()).append(" header.d=").append(dkim.domain());
		}
		if (dkim_any == false) ar.append("; dkim=none");
		ar.append("\r\n");

		String data_text = new String(e.data(), java.nio.charset.StandardCharsets.ISO_8859_1);
		String stripped = strip_own_authentication_results(data_text, host);
		String stamped = ar.toString() + stripped;
		e.replace_data(stamped.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1));
	}

	private String strip_own_authentication_results(String data_text, String host) {
		int split = data_text.indexOf("\r\n\r\n");
		int split_len = 4;
		if (split < 0) {
			split = data_text.indexOf("\n\n");
			split_len = 2;
		}
		if (split < 0) return data_text;

		String head = data_text.substring(0, split);
		String rest = data_text.substring(split + split_len);
		String[] line_list = head.replace("\r\n", "\n").split("\n", -1);

		StringBuilder out = new StringBuilder();
		boolean skipping = false;
		for (String line : line_list) {
			boolean continuation = line.startsWith(" ") || line.startsWith("\t");
			if (continuation == false) {
				skipping = false;
				int colon = line.indexOf(':');
				if (colon > 0 && line.substring(0, colon).equalsIgnoreCase("Authentication-Results")) {
					String value = line.substring(colon + 1).trim().toLowerCase();
					if (value.startsWith(host.toLowerCase())) skipping = true;
				}
			}
			if (skipping == false) out.append(line).append("\r\n");
		}
		out.append("\r\n").append(rest);
		return out.toString();
	}

	@Override
	public void start() {
		SMTPd.regist_plugin(
			ID,
			Optional.of(new SMTPEventListener() {
				@Override
				public void on_mail_from(SMTPMailFromEvent e) {
					String domain;
					int at = e.mail_from.lastIndexOf('@');
					if (at >= 0) {
						domain = e.mail_from.substring(at + 1);
					} else if (e.mail_from.isEmpty()) {
						//バウンスはHELOドメインでSPFを見る
						domain = e.helo_domain;
					} else {
						e.deny();
						return;
					}
					if (domain == null || domain.isEmpty()) {
						e.deny();
						return;
					}

					Spf.Outcome outcome = new Spf(e.remote_ip, e.mail_from, e.helo_domain).evaluate(domain);
					spf_by_session.put(e.session_id, outcome);
					SMTPd.log_print_info(ID, "SPF " + outcome.result() + " domain=" + domain + " ip=" + e.remote_ip);
					//拒否の判断はDATA終端のDMARC段で行う（DKIM救済を効かせるため）
				}

				@Override
				public void on_data_end(SMTPDataEndEvent e) {
					String from_domain = Dmarc.extract_from_domain(e.header("From"));
					Spf.Outcome spf = spf_by_session.get(e.session_id);
					java.util.List<Dkim.VerifyResult> dkim_list = Dkim.verify(e.data());

					if (from_domain == null) {
						stamp(e, spf, dkim_list, "fail", null);
						SMTPd.log_print_info(ID, "DMARC fail (invalid From header)");
						e.deny("Invalid From header");
						return;
					}

					Dmarc.Outcome outcome = Dmarc.evaluate(from_domain, spf, dkim_list);
					String dmarc_result = outcome.record_found() == false ? "none" : (outcome.pass() ? "pass" : "fail");
					stamp(e, spf, dkim_list, dmarc_result, from_domain);
					SMTPd.log_print_info(ID, "DMARC " + dmarc_result + " from=" + from_domain + " action=" + outcome.action() + " (" + outcome.detail() + ")");

					switch (outcome.action()) {
						case REJECT: {
							String reason = "DMARC policy reject";
							if (outcome.record_found() == false && spf != null && spf.exp_text() != null) {
								reason = spf.exp_text();
							} else if (outcome.record_found() == false) {
								reason = "SPF check failed";
							}
							e.deny(reason);
							break;
						}
						case QUARANTINE: {
							e.set_folder("Spam");
							break;
						}
						default: break;
					}
				}

				@Override
				public void on_disconnect(SMTPDisconnectEvent e) {
					spf_by_session.remove(e.session_id);
				}
			})
		);

		load_dkim_signer();

		SMTPd.log_print_ok(ID, "DMARC OK");
	}

	/**
	 * dkim.conf（domain= / selector= / key=鍵ファイル名）があれば署名を有効化する。
	 * 空行で区切って複数ドメイン分を書ける。key=省略時は dkim-<domain>.key
	 * （1件だけのときは従来どおり dkim.key）。
	 * 鍵ファイルが無ければ生成して保存し、DNSへ載せるレコードをログに出す。
	 */
	private void load_dkim_signer() {
		Optional<Path> dir_opt = SMTPd.plugin_directory(ID);
		if (dir_opt.isEmpty()) return;
		Path dir = dir_opt.get();
		Path conf_path = dir.resolve("dkim.conf");
		if (Files.exists(conf_path) == false) {
			SMTPd.log_print_info(ID, "dkim.confが無いためDKIM署名は無効");
			return;
		}

		try {
			java.util.List<java.util.Map<String, String>> block_list = new java.util.ArrayList<>();
			java.util.Map<String, String> block = new java.util.HashMap<>();
			for (String line : Files.readAllLines(conf_path)) {
				String trimmed = line.trim();
				if (trimmed.isEmpty()) {
					if (block.isEmpty() == false) {
						block_list.add(block);
						block = new java.util.HashMap<>();
					}
					continue;
				}
				if (trimmed.startsWith("#")) continue;
				int eq = trimmed.indexOf('=');
				if (eq < 0) continue;
				block.put(trimmed.substring(0, eq).trim(), trimmed.substring(eq + 1).trim());
			}
			if (block.isEmpty() == false) block_list.add(block);
			if (block_list.isEmpty()) {
				SMTPd.log_print_failed(ID, "dkim.confに設定がありません");
				return;
			}

			java.util.Map<String, DkimSigner> signer_map = new java.util.HashMap<>();
			for (java.util.Map<String, String> entry : block_list) {
				String domain = entry.get("domain");
				String selector = entry.get("selector");
				if (domain == null || selector == null) {
					SMTPd.log_print_failed(ID, "dkim.confにdomain/selectorが無いブロックがあります");
					continue;
				}
				String key_name = entry.get("key");
				if (key_name == null) key_name = block_list.size() == 1 ? "dkim.key" : "dkim-" + domain + ".key";

				Path key_path = dir.resolve(key_name);
				PrivateKey key;
				String public_base64;
				if (Files.exists(key_path)) {
					key = DkimSigner.load_key(key_path);
					public_base64 = public_key_base64(key_path, key);
				} else {
					KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
					gen.initialize(2048);
					KeyPair pair = gen.generateKeyPair();
					key = pair.getPrivate();
					String pem = "-----BEGIN PRIVATE KEY-----\n"
						+ Base64.getMimeEncoder(64, new byte[] { '\n' }).encodeToString(key.getEncoded())
						+ "\n-----END PRIVATE KEY-----\n";
					Files.writeString(key_path, pem);
					public_base64 = Base64.getEncoder().encodeToString(pair.getPublic().getEncoded());
					SMTPd.log_print_ok(ID, "DKIM鍵を生成しました: " + key_name);
				}

				DkimSigner signer = new DkimSigner(domain, selector, key);
				signer_map.put(domain.toLowerCase(), signer);
				String k = signer.algo().equals("ed25519-sha256") ? "ed25519" : "rsa";
				SMTPd.log_print_info(ID, "DKIM署名有効: d=" + domain + " s=" + selector + " a=" + signer.algo());
				SMTPd.log_print_info(ID, "DNSレコード: " + selector + "._domainkey." + domain + " TXT \"v=DKIM1; k=" + k + "; p=" + public_base64 + "\"");
			}
			if (signer_map.isEmpty()) {
				SMTPd.log_print_failed(ID, "dkim.confから有効な署名設定を作れませんでした");
				return;
			}

			boolean ok = SMTPd.regist_signer(ID, new MailSigner() {
				@Override
				public byte[] sign(String from, byte[] data) {
					int at = from == null ? -1 : from.lastIndexOf('@');
					String from_domain = at >= 0 ? from.substring(at + 1).toLowerCase() : "";
					DkimSigner signer = signer_map.get(from_domain);
					if (signer == null) return data;
					try {
						return signer.sign(data);
					} catch (Exception ex) {
						ex.printStackTrace();
						return data;
					}
				}
			});
			if (ok == false) {
				SMTPd.log_print_failed(ID, "署名プラグインは登録済みです");
				return;
			}
		} catch (Exception ex) {
			ex.printStackTrace();
			SMTPd.log_print_failed(ID, "DKIM署名の初期化に失敗: " + ex.getMessage());
		}
	}

	/**
	 * 既存の秘密鍵ファイルから公開鍵のbase64を得る（RSAのときだけ再導出できる）
	 */
	private String public_key_base64(Path key_path, PrivateKey key) {
		try {
			if (key instanceof java.security.interfaces.RSAPrivateCrtKey rsa) {
				java.security.spec.RSAPublicKeySpec spec = new java.security.spec.RSAPublicKeySpec(rsa.getModulus(), rsa.getPublicExponent());
				return Base64.getEncoder().encodeToString(java.security.KeyFactory.getInstance("RSA").generatePublic(spec).getEncoded());
			}
		} catch (Exception ex) {
			//下の案内文で済ませる
		}
		return "(秘密鍵から導出できません。生成時の公開鍵をDNSへ載せてください)";
	}

	@Override
	public void exit() {
		SMTPd.log_print_ok(ID, "DMARC 終了しました");
	}
}
