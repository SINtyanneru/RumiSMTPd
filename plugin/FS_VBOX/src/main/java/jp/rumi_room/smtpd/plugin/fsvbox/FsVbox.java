package jp.rumi_room.smtpd.plugin.fsvbox;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import jp.rumi_room.smtpd.api.SMTPd;
import jp.rumi_room.smtpd.api.Event.SMTPEventListener;
import jp.rumi_room.smtpd.api.Event.EventType.SMTPReceiveEvent;
import jp.rumi_room.smtpd.api.Mailbox.Mailbox;
import jp.rumi_room.smtpd.api.Mailbox.MailboxProvider;

/**
 * FS仮想メールボックス本体。
 * ユーザーはuser.csv、メールは mailbox/<user>/INBOX/<message_id>.eml に置く。
 */
public class FsVbox implements MailboxProvider, SMTPEventListener {
	private final static String ID = "FSVBOX";

	private final Path plugin_dir;
	private final UserTable user_table;

	public FsVbox(Path plugin_dir) {
		this.plugin_dir = plugin_dir;
		this.user_table = new UserTable(plugin_dir.resolve("user.csv"));
	}

	@Override
	public boolean authenticate(String username, String password) {
		return user_table.authenticate(username, password);
	}

	@Override
	public boolean prepare_receive(String recipient, String message_id) {
		return user_table.exists(recipient);
	}

	@Override
	public Mailbox open_mailbox(String username) {
		if (user_table.exists(username) == false) return null;
		return new FsMailbox(user_dir(username));
	}

	@Override
	public void on_receive(SMTPReceiveEvent e) {
		//フォルダ名にパス区切りが混ざっていたらINBOXへ落とす
		String folder = e.folder;
		if (folder == null || folder.isEmpty() || folder.contains("/") || folder.contains("\\") || folder.contains("..")) {
			folder = "INBOX";
		}
		Path inbox = user_dir(e.recipient).resolve(folder);
		try {
			Files.createDirectories(inbox);
			Files.write(inbox.resolve(e.message_id + ".eml"), e.data);
			SMTPd.log_print_ok(ID, "メールを保存しました: " + e.recipient + " (" + e.data.length + "バイト)");
		} catch (IOException ex) {
			SMTPd.log_print_failed(ID, "メール保存に失敗: " + e.recipient + " " + ex.getMessage());
			//Core側で451にして再送させるため、例外を投げ直す
			throw new RuntimeException(ex);
		}
	}

	/**
	 * ユーザーのメールボックス置き場（アドレスをパスに使える形へ直す）
	 */
	private Path user_dir(String email) {
		String safe = email.toLowerCase().replaceAll("[^a-z0-9@._+\\-]", "_");
		return plugin_dir.resolve("mailbox").resolve(safe);
	}
}
