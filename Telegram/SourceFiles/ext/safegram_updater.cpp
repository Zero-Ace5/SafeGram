/*
This file is part of SafeGram, a security-focused fork of Telegram Desktop.
Licensed under GNU GPL v3.
*/
#include "ext/safegram_updater.h"

#include "base/weak_ptr.h"
#include "core/version.h"
#include "lang/lang_keys.h"
#include "ui/basic_click_handlers.h"
#include "ui/layers/generic_box.h"
#include "ui/vertical_list.h"
#include "ui/widgets/labels.h"
#include "ui/wrap/vertical_layout.h"
#include "window/window_session_controller.h"

#include "styles/style_layers.h"

#include <QtCore/QJsonDocument>
#include <QtCore/QJsonObject>
#include <QtCore/QRegularExpression>
#include <QtCore/QUrl>
#include <QtNetwork/QNetworkAccessManager>
#include <QtNetwork/QNetworkReply>
#include <QtNetwork/QNetworkRequest>

#include <tuple>

namespace SafeGram {
namespace {

constexpr auto kLatestReleaseApiUrl
	= "https://api.github.com/repos/Zero-Ace5/SafeGram/releases/latest";
constexpr auto kReleasesPagePrefix
	= "https://github.com/Zero-Ace5/SafeGram/releases/";
constexpr auto kReleasesFallbackUrl
	= "https://github.com/Zero-Ace5/SafeGram/releases";
constexpr auto kTimeoutMs = 10000;

struct SemVer {
	int major = 0;
	int minor = 0;
	int patch = 0;
	bool valid = false;

	auto operator<=>(const SemVer &other) const {
		return std::tie(major, minor, patch)
			<=> std::tie(other.major, other.minor, other.patch);
	}
};

[[nodiscard]] SemVer ParseSemVer(const QString &text) {
	static const auto kRe = QRegularExpression(
		u"(\\d+)\\.(\\d+)\\.(\\d+)"_q);
	const auto m = kRe.match(text);
	if (!m.hasMatch()) {
		return {};
	}
	return {
		.major = m.captured(1).toInt(),
		.minor = m.captured(2).toInt(),
		.patch = m.captured(3).toInt(),
		.valid = true,
	};
}

[[nodiscard]] QString SanitizeReleaseUrl(const QString &raw) {
	const auto prefix = QString::fromLatin1(kReleasesPagePrefix);
	return raw.startsWith(prefix)
		? raw
		: QString::fromLatin1(kReleasesFallbackUrl);
}

void ShowReleaseResultBox(
		not_null<Window::SessionController*> controller,
		const QString &tagName,
		const QString &publishedAt,
		const QString &body,
		const QString &releaseUrl,
		bool newerBaseVersion) {
	const auto currentVer = QString::fromLatin1(AppVersionStr);
	auto notes = body.trimmed();
	if (notes.size() > 700) {
		notes = notes.left(700) + u"..."_q;
	}

	controller->show(Box([=](not_null<Ui::GenericBox*> box) {
		box->setTitle(rpl::single(newerBaseVersion
			? u"SafeGram Update Available"_q
			: u"SafeGram Release Status"_q));
		const auto container = box->verticalLayout();

		const auto summary = u"Current base version: v%1\nLatest GitHub release: %2%3"_q
			.arg(currentVer)
			.arg(tagName)
			.arg(publishedAt.isEmpty()
				? QString()
				: (u"\nPublished: "_q + publishedAt.left(10)));
		const auto summaryLbl = container->add(
			object_ptr<Ui::FlatLabel>(container, summary, st::boxLabel),
			st::boxRowPadding);
		summaryLbl->setSelectable(true);

		if (!notes.isEmpty()) {
			Ui::AddSkip(container);
			Ui::AddDivider(container);
			Ui::AddSkip(container);
			const auto notesLbl = container->add(
				object_ptr<Ui::FlatLabel>(container, notes, st::boxLabel),
				st::boxRowPadding);
			notesLbl->setSelectable(true);
		}

		box->addButton(rpl::single(u"Open GitHub Release"_q), [=] {
			UrlClickHandler::Open(releaseUrl);
			box->closeBox();
		});
		box->addButton(tr::lng_close(), [=] { box->closeBox(); });
	}));
}

} // namespace

void CheckForUpdates(
		not_null<Window::SessionController*> controller,
		bool silentIfUpToDate) {
	const auto weak = base::make_weak(controller);
	auto *manager = new QNetworkAccessManager();

	QNetworkRequest req(QUrl(QString::fromLatin1(kLatestReleaseApiUrl)));
	req.setHeader(
		QNetworkRequest::UserAgentHeader,
		u"SafeGram/%1"_q.arg(QString::fromLatin1(AppVersionStr)));
	req.setRawHeader("Accept", "application/vnd.github+json");
	req.setAttribute(
		QNetworkRequest::CookieLoadControlAttribute,
		QNetworkRequest::Manual);
	req.setAttribute(
		QNetworkRequest::CookieSaveControlAttribute,
		QNetworkRequest::Manual);
	req.setTransferTimeout(kTimeoutMs);

	auto *reply = manager->get(req);
	QObject::connect(reply, &QNetworkReply::finished, [weak, manager, reply, silentIfUpToDate] {
		const auto err = reply->error();
		const auto payload = reply->readAll();
		reply->deleteLater();
		manager->deleteLater();

		const auto ctrl = weak.get();
		if (!ctrl) {
			return;
		}
		if (err != QNetworkReply::NoError) {
			if (!silentIfUpToDate) {
				ctrl->showToast(u"Could not reach GitHub Releases."_q);
			}
			return;
		}

		auto parseError = QJsonParseError();
		const auto doc = QJsonDocument::fromJson(payload, &parseError);
		if (parseError.error != QJsonParseError::NoError || !doc.isObject()) {
			if (!silentIfUpToDate) {
				ctrl->showToast(u"Invalid response from GitHub Releases."_q);
			}
			return;
		}

		const auto obj = doc.object();
		const auto tag = obj.value(u"tag_name"_q).toString().trimmed();
		const auto htmlUrl = SanitizeReleaseUrl(
			obj.value(u"html_url"_q).toString().trimmed());
		const auto published = obj.value(u"published_at"_q).toString().trimmed();
		const auto body = obj.value(u"body"_q).toString();
		if (tag.isEmpty()) {
			if (!silentIfUpToDate) {
				ctrl->showToast(u"No SafeGram releases found."_q);
			}
			return;
		}

		const auto currentVer = ParseSemVer(QString::fromLatin1(AppVersionStr));
		const auto latestVer = ParseSemVer(tag);
		const auto newerBase = currentVer.valid
			&& latestVer.valid
			&& (latestVer > currentVer);

		if (silentIfUpToDate) {
			if (newerBase) {
				ctrl->showToast(
					u"SafeGram %1 is available on GitHub Releases."_q.arg(tag));
			}
			return;
		}

		ShowReleaseResultBox(ctrl, tag, published, body, htmlUrl, newerBase);
	});
}

} // namespace SafeGram
