package jp.rumi_room.smtpd.api.Event;

import jp.rumi_room.smtpd.api.Event.EventType.SMTPConnectEvent;
import jp.rumi_room.smtpd.api.Event.EventType.SMTPDisconnectEvent;

public interface SMTPEventListener {
	default void on_connect(SMTPConnectEvent e) {}
	default void on_disconnect(SMTPDisconnectEvent e) {}
}
