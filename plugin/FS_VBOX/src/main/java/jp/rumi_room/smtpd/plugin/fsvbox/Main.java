package jp.rumi_room.smtpd.plugin.fsvbox;

import java.util.Optional;

import jp.rumi_room.smtpd.api.PluginEntryPoint;
import jp.rumi_room.smtpd.api.SMTPd;
import jp.rumi_room.smtpd.api.Event.SMTPEventListener;

public class Main implements PluginEntryPoint{
	private final static String ID = "FSVBOX";

	@Override
	public void start() {
		SMTPd.regist_plugin(
			ID,
			Optional.of(new SMTPEventListener() {
				
			})
		);

		SMTPd.log_print_ok(ID, "FS仮想ﾒｰﾙﾎﾞｯｸｽ OK");
	}

	@Override
	public void exit() {
		SMTPd.log_print_ok(ID, "FS仮想ﾒｰﾙﾎﾞｯｸｽ 終了しました");
	}
}
