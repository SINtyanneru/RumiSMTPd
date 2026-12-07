package jp.rumi_room.smtpd.plugin.fsvbox;

import java.nio.file.Path;
import java.util.Optional;

import jp.rumi_room.smtpd.api.PluginEntryPoint;
import jp.rumi_room.smtpd.api.SMTPd;

public class Main implements PluginEntryPoint {
	private final static String ID = "FSVBOX";

	@Override
	public void start() {
		FsVbox fsvbox = new FsVbox(resolve_plugin_dir());

		SMTPd.regist_plugin(
			ID,
			Optional.of(fsvbox)
		);

		boolean ok = SMTPd.regist_mailbox_provider(ID, fsvbox);
		if (ok) {
			SMTPd.log_print_ok(ID, "FS仮想ﾒｰﾙﾎﾞｯｸｽ OK");
		} else {
			SMTPd.log_print_failed(ID, "メールボックスは既に登録されています");
		}
	}

	@Override
	public void exit() {
		SMTPd.log_print_ok(ID, "FS仮想ﾒｰﾙﾎﾞｯｸｽ 終了しました");
	}

	/**
	 * プラグインディレクトリ（user.csvとmailbox/の置き場）
	 */
	private Path resolve_plugin_dir() {
		Optional<Path> dir = SMTPd.plugin_directory(ID);
		if (dir.isPresent()) return dir.get();
		try {
			return Path.of(Main.class.getProtectionDomain().getCodeSource().getLocation().toURI()).getParent();
		} catch (Exception ex) {
			return Path.of(".");
		}
	}
}
