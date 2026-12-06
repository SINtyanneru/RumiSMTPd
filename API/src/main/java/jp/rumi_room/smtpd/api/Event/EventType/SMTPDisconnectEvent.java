package jp.rumi_room.smtpd.api.Event.EventType;

public class SMTPDisconnectEvent {
	public final String session_id;
	public final String remote_address;

	public SMTPDisconnectEvent(String session_id, String remote_address) {
		this.session_id = session_id;
		this.remote_address = remote_address;
	}
}
