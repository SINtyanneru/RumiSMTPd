package jp.rumi_room.smtpd.api.Type;

import java.nio.file.Path;
import java.util.Optional;

import jp.rumi_room.smtpd.api.Event.SMTPEventListener;

public record Plugin(
	String id,
	Optional<SMTPEventListener> smtp_event_listener,
	Path directory
) {}
