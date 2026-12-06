package jp.rumi_room.smtpd.api.Event.EventType;

public class SMTPConnectEvent {
	public final String remote_address;

	public SMTPConnectEvent(String remote_address) {
		this.remote_address = remote_address;
	}
}
