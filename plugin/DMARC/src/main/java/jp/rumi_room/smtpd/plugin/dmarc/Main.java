package jp.rumi_room.smtpd.plugin.dmarc;

import java.util.Optional;

import jp.rumi_room.smtpd.api.PluginEntryPoint;
import jp.rumi_room.smtpd.api.SMTPd;
import jp.rumi_room.smtpd.api.Event.SMTPEventListener;
import jp.rumi_room.smtpd.api.Event.EventType.SMTPMailFromEvent;
import jp.rumi_room.smtpd.plugin.dmarc.DNS.SpfResult;

public class Main implements PluginEntryPoint{
	private final static String ID = "DMARC";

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

					boolean spf_ok = false;

					SpfResult spf_record = DNS.get_spf(domain);
					String[] parts = spf_record.record().trim().split("\\s+");
					for (String t : parts) {
						if (t.equals("v=spf1")) continue;

						if (t.startsWith("ipv4:")) {
							//TODO:めんどいのでLLMにやらせる
						} else if (t.startsWith("include:")) {
							//TODO:外部のSPFを読み込む
						} else if (t.equals("mx")) {
							//MXレコードを取る
							Optional<String[]> mx_list = DNS.get_mx(domain);
							if (mx_list.isEmpty()) continue;

							for (String mx : mx_list.get()) {
								if (mx.equals(e.remote_ip)) {
									spf_ok = true;
									break;
								}
							}
						} else if (t.endsWith("all")) {
							//TODO:~allとかを読むべき
							//NOTE:やるにはdeny以外が必要、迷惑メール扱いとか
						}
					}

					if (spf_ok == false) {
						e.deny();
					}
				}
			})
		);

		SMTPd.log_print_ok(ID, "DMARC OK");
	}

	@Override
	public void exit() {
		SMTPd.log_print_ok(ID, "DMARC 終了しました");
	}
}
