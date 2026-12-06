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
import jp.rumi_room.smtpd.api.Event.EventType.SMTPDisconnectEvent;
import jp.rumi_room.smtpd.api.Event.EventType.SMTPMailFromEvent;

public class Main implements PluginEntryPoint{
	private final static String ID = "DMARC";

	//SPF結果をセッションごとに覚えて、DMARC段（DATA終端）で使う
	private final Map<String, Spf.Outcome> spf_by_session = new ConcurrentHashMap<String, Spf.Outcome>();

	public Spf.Outcome spf_outcome(String session_id) {
		return spf_by_session.get(session_id);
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

					//failのときだけMAIL FROMで拒否する。他はDMARC段の判定に回す
					if (outcome.result() == Spf.Result.FAIL) {
						e.deny("SPF check failed");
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
			String domain = null;
			String selector = null;
			String key_name = "dkim.key";
			for (String line : Files.readAllLines(conf_path)) {
				String trimmed = line.trim();
				if (trimmed.isEmpty() || trimmed.startsWith("#")) continue;
				int eq = trimmed.indexOf('=');
				if (eq < 0) continue;
				String name = trimmed.substring(0, eq).trim();
				String value = trimmed.substring(eq + 1).trim();
				if (name.equals("domain")) domain = value;
				else if (name.equals("selector")) selector = value;
				else if (name.equals("key")) key_name = value;
			}
			if (domain == null || selector == null) {
				SMTPd.log_print_failed(ID, "dkim.confにdomain/selectorがありません");
				return;
			}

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
			boolean ok = SMTPd.regist_signer(ID, new MailSigner() {
				@Override
				public byte[] sign(String from, byte[] data) {
					int at = from == null ? -1 : from.lastIndexOf('@');
					String from_domain = at >= 0 ? from.substring(at + 1) : "";
					if (from_domain.equalsIgnoreCase(signer.domain()) == false) return data;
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

			String k = signer.algo().equals("ed25519-sha256") ? "ed25519" : "rsa";
			SMTPd.log_print_info(ID, "DKIM署名有効: d=" + domain + " s=" + selector + " a=" + signer.algo());
			SMTPd.log_print_info(ID, "DNSレコード: " + selector + "._domainkey." + domain + " TXT \"v=DKIM1; k=" + k + "; p=" + public_base64 + "\"");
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
