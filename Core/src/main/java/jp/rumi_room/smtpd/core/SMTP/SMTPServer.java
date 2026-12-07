package jp.rumi_room.smtpd.core.SMTP;

import java.io.*;
import java.net.*;
import java.util.concurrent.*;

import jp.rumi_room.smtpd.core.Main;
import jp.rumi_room.smtpd.core.TlsUtil;
import su.rumishistem.rumi_java_logger.SeverityLevel;

public class SMTPServer {
	//submission=true は提出側（AUTH必須）
	public static void start(int port, int pool_size, boolean submission, String host, TlsUtil.Mode tls_mode, javax.net.ssl.SSLContext ssl_context) {
		new Thread(new Runnable() {
			@Override
			public void run() {
				start_listener(port, pool_size, submission, host, tls_mode, ssl_context);
			}
		}).start();
	}

	private static void start_listener(int port, int pool_size, boolean submission, String host, TlsUtil.Mode tls_mode, javax.net.ssl.SSLContext ssl_context) {
		ExecutorService pool = Executors.newFixedThreadPool(pool_size);
		String label = submission ? "提出" : "配送";

		ServerSocket server;
		try {
			server = TlsUtil.server_socket(port, host, tls_mode, ssl_context);

			Main.logger.print(SeverityLevel.Ok, "SMTPｻｰﾊﾞｰ " + label + "が起動しました（ポート" + port + "）。");

			Runtime.getRuntime().addShutdownHook(new Thread(new Runnable() {
				@Override
				public void run() {
					try {
						server.close();
					} catch (IOException ex) {
						return;
					}
				}
			}));
		} catch (IOException ex) {
			ex.printStackTrace();
			Main.logger.print(SeverityLevel.Error, "SMTPｻｰﾊﾞｰ " + label + "を起動できませんでした");
			System.exit(1);
			return;
		}

		while (true) {
			try {
				final Socket socket = server.accept();
				pool.execute(new Runnable() {
					@Override
					public void run() {
						try {
							TransferHandler handler = new TransferHandler(socket, submission, tls_mode, ssl_context);
							handler.start();
						} catch (Exception ex) {
							try {
								socket.close();
							} catch (IOException ex2) {
								//無視
							}
						}
					}
				});
			} catch (IOException ex) {
			}
		}
	}
}
