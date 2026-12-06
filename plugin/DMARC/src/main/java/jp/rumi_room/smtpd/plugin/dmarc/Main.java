package jp.rumi_room.smtpd.plugin.dmarc;

import java.util.Optional;

import jp.rumi_room.smtpd.api.PluginEntryPoint;
import jp.rumi_room.smtpd.api.SMTPd;
import jp.rumi_room.smtpd.api.Event.SMTPEventListener;
import jp.rumi_room.smtpd.api.Event.EventType.SMTPMailFromEvent;

public class Main implements PluginEntryPoint{
	private final static String ID = "DMARC";

	@Override
	public void start() {
		SMTPd.regist_plugin(
			ID,
			Optional.of(new SMTPEventListener() {
				@Override
				public void on_mail_from(SMTPMailFromEvent e) {
					String address_domain = e.mail_from.split("@")[1];
					if (address_domain == null || address_domain.equals("")) {
						e.deny();
						return;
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
