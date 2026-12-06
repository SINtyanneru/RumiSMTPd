package jp.rumi_room.smtpd.api.Event;

import jp.rumi_room.smtpd.api.Event.EventType.SMTPConnectEvent;
import jp.rumi_room.smtpd.api.Event.EventType.SMTPDataEndEvent;
import jp.rumi_room.smtpd.api.Event.EventType.SMTPDisconnectEvent;
import jp.rumi_room.smtpd.api.Event.EventType.SMTPMailFromEvent;
import jp.rumi_room.smtpd.api.Event.EventType.SMTPReceiveEvent;

public interface SMTPEventListener {
	default void on_connect(SMTPConnectEvent e) {}
	default void on_disconnect(SMTPDisconnectEvent e) {}
	default void on_mail_from(SMTPMailFromEvent e) {}
	default void on_data_end(SMTPDataEndEvent e) {}
	default void on_receive(SMTPReceiveEvent e) {}
}
