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

	//ドメインの最低限の構文検証（空ラベル・空白・制御文字を弾く）
	private boolean is_valid_domain(String domain) {
		if (domain.isEmpty() || domain.length() > 253) return false;
		for (String label : domain.split("\\.", -1)) {
			if (label.isEmpty() || label.length() > 63) return false;
			if (label.startsWith("-") || label.endsWith("-")) return false;
			for (int i = 0; i < label.length(); i++) {
				char c = label.charAt(i);
				boolean ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
				if (ok == false) return false;
			}
		}
		return true;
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
		for (int i = 0; i < line_list.length; i++) {
			String line = line_list[i];
			boolean continuation = line.startsWith(" ") || line.startsWith("\t");
			if (continuation == false) {
				skipping = false;
				int colon = line.indexOf(':');
				if (colon > 0 && line.substring(0, colon).equalsIgnoreCase("Authentication-Results")) {
					//継続行まで集めてunfoldした値で判定する（authserv-idを継続行に隠す回避を防ぐ）
					StringBuilder value = new StringBuilder(line.substring(colon + 1).trim());
					for (int j = i + 1; j < line_list.length; j++) {
						String next = line_list[j];
						if (next.startsWith(" ") == false && next.startsWith("\t") == false) break;
						value.append(" ").append(next.trim());
					}
					String authserv = value.toString().split("[;\\s]", 2)[0];
					if (authserv.equalsIgnoreCase(host)) skipping = true;
				}
			}
			if (skipping == false) out.append(line).append("\r\n");
		}
		out.append("\r\n").append(rest);
		return out.toString();
	}

	@Override
	public void start() {
		//PSL初期化を起動時に済ませる（失敗したらプラグイン起動を落とす）
		OrgDomain.init();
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
					SMTPd.log_print_info(ID, "SPF " + outcome.result() + " domain=" + domain + " ip=" + e.remote_ip + (outcome.detail() != null ? " (" + outcome.detail() + ")" : ""));
					//拒否の判断はDATA終端のDMARC段で行う（DKIM救済を効かせるため）
				}

				@Override
				public void on_data_end(SMTPDataEndEvent e) {
					//Fromが複数あるメールはDMARC判定をすり抜けられるため拒否する（RFC 7489: Fromは1つ）
					if (e.header_list("From").size() != 1) {
						SMTPd.log_print_info(ID, "DMARC fail (From header count != 1)");
						e.deny("Invalid From header");
						return;
					}
					String from_domain = Dmarc.extract_from_domain(e.header("From"));
					if (from_domain != null && is_valid_domain(from_domain) == false) from_domain = null;
					Spf.Outcome spf = spf_by_session.get(e.session_id);
					java.util.List<Dkim.VerifyResult> dkim_list = Dkim.verify(e.data());
					for (Dkim.VerifyResult dkim : dkim_list) {
						SMTPd.log_print_info(ID, "DKIM " + dkim.result() + " d=" + dkim.domain() + " s=" + dkim.selector() + " (" + dkim.detail() + ")");
					}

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
						case TEMPFAIL: {
							//451（一時失敗）で送信側の再送に委ねる。再送時に再判定される
							e.tempfail("DMARC temperror, try again later");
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
	 * CoreのConfig.iniの[DKIM_<domain>]があれば署名を有効化する。
	 * 鍵ファイル（作業ディレクトリからの相対パス）が無ければ生成して保存し、
	 * DNSへ載せるレコードをログに出す。
	 */
	private void load_dkim_signer() {
		java.util.List<jp.rumi_room.smtpd.api.DkimConfig> config_list = SMTPd.dkim_config_list();
		if (config_list.isEmpty()) {
			SMTPd.log_print_info(ID, "DKIM設定が無いためDKIM署名は無効");
			return;
		}

		String rua = SMTPd.dmarc_rua();
		if (rua.equals("") == false) {
			SMTPd.log_print_info(ID, "DMARC rua（DNS公開値）: rua=mailto:" + rua);
		}

		try {
			java.util.Map<String, DkimSigner> signer_map = new java.util.HashMap<>();
			for (jp.rumi_room.smtpd.api.DkimConfig entry : config_list) {
				String domain = entry.domain();
				String selector = entry.selector();
				Path key_path = Path.of(entry.key_path());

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
					try {
						Files.setPosixFilePermissions(key_path, java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"));
					} catch (Exception ex) {
						//POSIX権限が使えない環境では既定のまま
					}
					public_base64 = Base64.getEncoder().encodeToString(pair.getPublic().getEncoded());
					SMTPd.log_print_ok(ID, "DKIM鍵を生成しました: " + entry.key_path());
				}

				DkimSigner signer = new DkimSigner(domain, selector, key);
				signer_map.put(domain.toLowerCase(), signer);
				String k = signer.algo().equals("ed25519-sha256") ? "ed25519" : "rsa";
				SMTPd.log_print_info(ID, "DKIM署名有効: d=" + domain + " s=" + selector + " a=" + signer.algo());
				SMTPd.log_print_info(ID, "DNSレコード: " + selector + "._domainkey." + domain + " TXT \"v=DKIM1; k=" + k + "; p=" + public_base64 + "\"");
			}
			if (signer_map.isEmpty()) {
				SMTPd.log_print_failed(ID, "DKIM設定から有効な署名設定を作れませんでした");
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
						//署名失敗を無署名送信に化けさせない（SendQueueが451にする）
						throw new RuntimeException("DKIM sign failed", ex);
					}
				}
			});
			if (ok == false) {
				SMTPd.log_print_failed(ID, "署名プラグインは登録済みです");
				return;
			}
		} catch (Exception ex) {
			//DKIM設定があるのに署名できない状態で劣化起動しない
			ex.printStackTrace();
			SMTPd.log_print_failed(ID, "DKIM署名の初期化に失敗: " + ex.getMessage());
			throw new RuntimeException("DKIM signer init failed", ex);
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
