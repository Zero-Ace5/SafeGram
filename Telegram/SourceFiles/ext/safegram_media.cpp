/*
This file is part of SafeGram, a security-focused fork of Telegram Desktop.
Licensed under GNU GPL v3.
*/
#include "ext/safegram_media.h"

#include "base/weak_ptr.h"
#include "core/application.h"
#include "core/file_utilities.h"
#include "data/data_peer.h"
#include "ext/safegram_archive.h"
#include "ext/safegram_settings.h"
#include "history/history.h"
#include "history/history_item.h"
#include "lang/lang_keys.h"
#include "mainwindow.h"
#include "ui/layers/generic_box.h"
#include "ui/vertical_list.h"
#include "ui/widgets/labels.h"
#include "ui/wrap/vertical_layout.h"
#include "window/window_controller.h"
#include "window/window_session_controller.h"

#include "styles/style_layers.h"

#include <QtCore/QDateTime>
#include <QtCore/QElapsedTimer>
#include <QtCore/QFileInfo>
#include <QtCore/QPointer>
#include <QtCore/QProcess>
#include <QtCore/QTimer>
#include <QtGui/QClipboard>
#include <QtGui/QFont>
#include <QtGui/QFontMetrics>
#include <QtGui/QGuiApplication>
#include <QtGui/QImage>
#include <QtGui/QPainter>
#include <QtGui/QPainterPath>
#include <QtNetwork/QTcpSocket>

#include <array>

#ifdef Q_OS_WIN
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif // Q_OS_WIN

namespace SafeGram {
namespace {

[[nodiscard]] QImage RenderMessageShotImage(
		const QString &author,
		const QString &chatTitle,
		const QString &timestamp,
		const QString &text,
		bool anonymize) {
	const auto width = 760;
	const auto margin = 36;
	const auto pad = 28;
	const auto innerWidth = width - 2 * margin - 2 * pad;

	const auto displayAuthor = anonymize ? u"Anonymous"_q : author;
	const auto displayChat = anonymize ? u"Private Chat"_q : chatTitle;
	const auto body = text.isEmpty() ? u"[Media / Attachment]"_q : text;

	QFont headerFont(u"Segoe UI"_q, 13, QFont::DemiBold);
	QFont subFont(u"Segoe UI"_q, 10);
	QFont bodyFont(u"Segoe UI"_q, 12);

	QFontMetrics bodyFm(bodyFont);
	const auto bodyRect = bodyFm.boundingRect(
		QRect(0, 0, innerWidth, 10000),
		Qt::TextWordWrap,
		body);

	const auto cardHeight = pad + 26 + 20 + 14 + std::max(bodyRect.height(), 28) + 22 + pad;
	const auto height = cardHeight + 2 * margin;

	QImage img(width, height, QImage::Format_ARGB32_Premultiplied);
	img.fill(QColor(18, 22, 28));

	QPainter p(&img);
	p.setRenderHint(QPainter::Antialiasing, true);
	p.setRenderHint(QPainter::TextAntialiasing, true);

	QPainterPath cardPath;
	cardPath.addRoundedRect(
		QRectF(margin, margin, width - 2 * margin, cardHeight),
		18.0,
		18.0);
	p.fillPath(cardPath, QColor(30, 36, 46));
	p.setPen(QPen(QColor(58, 70, 88), 1.5));
	p.drawPath(cardPath);

	const auto x = margin + pad;
	auto y = margin + pad;

	p.setFont(headerFont);
	p.setPen(QColor(118, 196, 255));
	p.drawText(QRect(x, y, innerWidth, 26), Qt::AlignLeft | Qt::AlignVCenter, displayAuthor);
	y += 26;

	p.setFont(subFont);
	p.setPen(QColor(150, 162, 178));
	p.drawText(
		QRect(x, y, innerWidth, 20),
		Qt::AlignLeft | Qt::AlignVCenter,
		displayChat + u"  •  "_q + timestamp);
	y += 34;

	p.setFont(bodyFont);
	p.setPen(QColor(238, 242, 248));
	p.drawText(
		QRect(x, y, innerWidth, bodyRect.height() + 8),
		Qt::TextWordWrap,
		body);

	p.end();
	return img;
}

void ShowMessageShotBoxImpl(
		not_null<Window::SessionController*> controller,
		const QString &author,
		const QString &chatTitle,
		const QString &timestamp,
		const QString &text,
		bool anonymize) {
	controller->show(Box([=](not_null<Ui::GenericBox*> box) {
		box->setTitle(rpl::single(u"Message Shot Card"_q));
		const auto container = box->verticalLayout();

		const auto preview = u"Author: %1\nChat: %2\nTime: %3\n\n%4"_q
			.arg(anonymize ? u"Anonymous (hidden)"_q : author)
			.arg(anonymize ? u"Private Chat (hidden)"_q : chatTitle)
			.arg(timestamp)
			.arg(text.isEmpty() ? u"[Media / Attachment]"_q : text.left(400));
		container->add(
			object_ptr<Ui::FlatLabel>(container, preview, st::boxLabel),
			st::boxRowPadding);

		box->addButton(rpl::single(u"Copy Image"_q), [=] {
			const auto img = RenderMessageShotImage(
				author,
				chatTitle,
				timestamp,
				text,
				anonymize);
			if (const auto cb = QGuiApplication::clipboard()) {
				cb->setImage(img);
			}
			box->closeBox();
			controller->showToast(u"Message Shot copied to clipboard."_q);
		});
		box->addButton(rpl::single(u"Save PNG"_q), [=] {
			const auto img = RenderMessageShotImage(
				author,
				chatTitle,
				timestamp,
				text,
				anonymize);
			box->closeBox();
			FileDialog::GetWritePath(
				controller->widget().get(),
				u"Save Message Shot"_q,
				u"PNG image (*.png)"_q,
				u"safegram-shot.png"_q,
				[=](QString &&path) {
					if (path.isEmpty()) {
						return;
					}
					if (!img.save(path, "PNG")) {
						controller->showToast(u"Failed to save PNG."_q);
						return;
					}
					RestrictFileToOwner(path);
					controller->showToast(u"Message Shot saved."_q);
				});
		});
		box->addLeftButton(
			rpl::single(anonymize ? u"Show Author"_q : u"Hide Author"_q),
			[=] {
				box->closeBox();
				ShowMessageShotBoxImpl(
					controller,
					author,
					chatTitle,
					timestamp,
					text,
					!anonymize);
			});
	}));
}

} // namespace

void ApplyWindowsBackdrop(QWidget *window, int mode) {
#ifdef Q_OS_WIN
	if (!window) {
		return;
	}
	const auto hwnd = reinterpret_cast<HWND>(window->winId());
	if (!hwnd) {
		return;
	}
	using DwmSetWindowAttributeFn = HRESULT(WINAPI*)(
		HWND,
		DWORD,
		LPCVOID,
		DWORD);
	static const auto fn = []() -> DwmSetWindowAttributeFn {
		const auto mod = LoadLibraryExW(
			L"dwmapi.dll",
			nullptr,
			LOAD_LIBRARY_SEARCH_SYSTEM32);
		return mod
			? reinterpret_cast<DwmSetWindowAttributeFn>(
				GetProcAddress(mod, "DwmSetWindowAttribute"))
			: nullptr;
	}();
	if (!fn) {
		return;
	}
	// DWMWA_SYSTEMBACKDROP_TYPE = 38:
	// 1 = DWMSBT_NONE, 2 = DWMSBT_MAINWINDOW (Mica), 3 = DWMSBT_TRANSIENTWINDOW (Acrylic).
	constexpr DWORD kDwmSystemBackdropType = 38;
	const DWORD backdrop = (mode == 1)
		? 2
		: (mode == 2)
		? 3
		: 1;
	fn(hwnd, kDwmSystemBackdropType, &backdrop, sizeof(backdrop));
#else
	Q_UNUSED(window);
	Q_UNUSED(mode);
#endif
}

void RefreshAllWindowBackdrops() {
	if (!Core::IsAppLaunched()) {
		return;
	}
	const auto mode = Settings::Instance().winBackdropMode();
	Core::App().enumerateWindows([mode](not_null<Window::Controller*> w) {
		ApplyWindowsBackdrop(w->widget().get(), mode);
	});
}

bool LaunchExternalVideoPlayer(const QString &filePath) {
	const auto player = Settings::Instance().externalVideoPlayer();
	if (player.isEmpty() || filePath.isEmpty() || !QFileInfo::exists(player)) {
		return false;
	}
	return QProcess::startDetached(player, { filePath });
}

void ShowMessageShotBox(
		not_null<Window::SessionController*> controller,
		not_null<HistoryItem*> item) {
	const auto author = item->author()->name();
	const auto chatTitle = item->history()->peer->name();
	const auto timestamp = QDateTime::fromSecsSinceEpoch(
		static_cast<qint64>(item->date())).toString(u"yyyy-MM-dd HH:mm"_q);
	const auto text = item->originalText().text;
	ShowMessageShotBoxImpl(controller, author, chatTitle, timestamp, text, false);
}

void ShowDcDiagnosticsBox(not_null<Window::SessionController*> controller) {
	struct DcTarget {
		int id;
		const char *region;
		const char *ip;
	};
	static constexpr std::array<DcTarget, 5> kDcs = {{
		{ 1, "Miami (US)", "149.154.175.53" },
		{ 2, "Amsterdam (NL)", "149.154.167.51" },
		{ 3, "Miami (US)", "149.154.175.100" },
		{ 4, "Amsterdam (NL)", "149.154.167.91" },
		{ 5, "Singapore (SG)", "91.108.56.130" },
	}};

	controller->show(Box([=](not_null<Ui::GenericBox*> box) {
		box->setTitle(rpl::single(u"Telegram DC1–DC5 Latency Diagnostics"_q));
		const auto container = box->verticalLayout();

		auto labels = std::make_shared<std::array<QPointer<Ui::FlatLabel>, 5>>();
		for (int i = 0; i < 5; ++i) {
			const auto initial = u"DC%1 (%2) — %3:443  •  Testing..."_q
				.arg(kDcs[i].id)
				.arg(QString::fromLatin1(kDcs[i].region))
				.arg(QString::fromLatin1(kDcs[i].ip));
			(*labels)[i] = container->add(
				object_ptr<Ui::FlatLabel>(container, initial, st::boxLabel),
				st::boxRowPadding);
			Ui::AddSkip(container);
		}

		for (int i = 0; i < 5; ++i) {
			auto *sock = new QTcpSocket(box.get());
			auto timer = std::make_shared<QElapsedTimer>();
			auto finished = std::make_shared<bool>(false);
			timer->start();
			const auto finish = [labels, i, sock, finished](const QString &status) {
				if (*finished) {
					return;
				}
				*finished = true;
				if (const auto lbl = (*labels)[i]) {
					lbl->setText(u"DC%1 (%2) — %3:443  •  %4"_q
						.arg(kDcs[i].id)
						.arg(QString::fromLatin1(kDcs[i].region))
						.arg(QString::fromLatin1(kDcs[i].ip))
						.arg(status));
				}
				sock->abort();
				sock->deleteLater();
			};
			QObject::connect(sock, &QTcpSocket::connected, [timer, finish] {
				finish(u"%1 ms"_q.arg(timer->elapsed()));
			});
			QObject::connect(sock, &QTcpSocket::errorOccurred, [finish](QAbstractSocket::SocketError) {
				finish(u"Unreachable"_q);
			});
			QTimer::singleShot(4000, sock, [finish] {
				finish(u"Timeout (>4000 ms)"_q);
			});
			sock->connectToHost(QString::fromLatin1(kDcs[i].ip), 443);
		}

		box->addButton(tr::lng_close(), [=] { box->closeBox(); });
	}));
}

} // namespace SafeGram
