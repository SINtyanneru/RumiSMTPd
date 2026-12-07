package jp.rumi_room.smtpd.api.Internal;

import java.util.List;

/**
 * 送信キューへの投入口（Coreが実装する）。
 */
public interface SendHook {
	/**
	 * メールを送信キューへ入れる
	 * @return 入れられたらtrue
	 */
	boolean send(String from, List<String> rcpt_list, byte[] data);
}
