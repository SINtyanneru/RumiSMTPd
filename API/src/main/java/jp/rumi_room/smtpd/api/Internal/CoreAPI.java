package jp.rumi_room.smtpd.api.Internal;

public class CoreAPI {
	public static LoggerHook logger_info_hook;
	public static LoggerHook logger_ok_hook;
	public static LoggerHook logger_failed_hook;

	public static void set_logger_info_hook(LoggerHook hook) {
		logger_info_hook = hook;
	}

	public static void set_logger_ok_hook(LoggerHook hook) {
		logger_ok_hook = hook;
	}

	public static void set_logger_failed_hook(LoggerHook hook) {
		logger_failed_hook = hook;
	}
}
