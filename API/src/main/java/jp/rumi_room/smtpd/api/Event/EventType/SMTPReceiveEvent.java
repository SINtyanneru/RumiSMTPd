package jp.rumi_room.smtpd.api.Event.EventType;

/**
 * メールを受信したイベント。
 * dataは受信したバイト列そのもの（ドット外し済み、CRLF改行）。
 * folderは配送先フォルダ（既定はINBOX。DATA終端イベントで変更できる）。
 */
public class SMTPReceiveEvent {
	public final String recipient;
	public final String message_id;
	public final byte[] data;
	public final String folder;

	public SMTPReceiveEvent(String recipient, String message_id, byte[] data, String folder) {
		this.recipient = recipient;
		this.message_id = message_id;
		this.data = data;
		this.folder = folder;
	}
}
