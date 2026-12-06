package jp.rumi_room.smtpd.api.Event.EventType;

/**
 * メールを受信したイベント。
 * dataは受信したバイト列そのもの（ドット外し済み、CRLF改行）。
 */
public class SMTPReceiveEvent {
	public final String recipient;
	public final String message_id;
	public final byte[] data;

	public SMTPReceiveEvent(String recipient, String message_id, byte[] data) {
		this.recipient = recipient;
		this.message_id = message_id;
		this.data = data;
	}
}
