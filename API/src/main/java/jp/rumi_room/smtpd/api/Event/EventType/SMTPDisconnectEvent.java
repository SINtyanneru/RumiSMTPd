package jp.rumi_room.smtpd.api.Event.EventType;

public class SMTPDisconnectEvent {
	public final String remote_address;

	public SMTPDisconnectEvent(String remote_address) {
		this.remote_address = remote_address;
	}
}
