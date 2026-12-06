package jp.rumi_room.smtpd.api.Type;

import jp.rumi_room.smtpd.api.Event.SMTPEventListener;

public record Plugin(
	String id,
	SMTPEventListener smtp_event_listener
) {}
