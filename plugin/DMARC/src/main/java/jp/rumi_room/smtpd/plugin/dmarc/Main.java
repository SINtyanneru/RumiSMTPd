package jp.rumi_room.smtpd.plugin.dmarc;

import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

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

		SMTPd.log_print_ok(ID, "DMARC OK");
	}

	@Override
	public void exit() {
		SMTPd.log_print_ok(ID, "DMARC 終了しました");
	}
}
