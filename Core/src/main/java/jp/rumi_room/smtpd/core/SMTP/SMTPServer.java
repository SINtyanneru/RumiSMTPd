package jp.rumi_room.smtpd.core.SMTP;

import java.io.*;
import java.net.*;
import java.util.concurrent.*;

import jp.rumi_room.smtpd.core.Main;
import su.rumishistem.rumi_java_logger.SeverityLevel;

public class SMTPServer {
	private static ExecutorService transfer_pool;

	public static void start() {
		new Thread(new Runnable() {
			@Override
			public void run() {
				start_transfer();
			}
		}).start();
	}

	private static void start_transfer() {
		transfer_pool = Executors.newFixedThreadPool(10);

		ServerSocket server;
		try {
			server = new ServerSocket(25);

			Main.logger.print(SeverityLevel.Ok, "SMTPｻｰﾊﾞｰ 配送が起動しました。");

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
			Main.logger.print(SeverityLevel.Error, "SMTPｻｰﾊﾞｰ 配送を起動できませんでした");
			System.exit(1);
			return;
		}

		while (true) {
			try {
				final Socket socket = server.accept();
				transfer_pool.execute(new Runnable() {
					@Override
					public void run() {
						try {
							TransferHandler handler = new TransferHandler(socket);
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
