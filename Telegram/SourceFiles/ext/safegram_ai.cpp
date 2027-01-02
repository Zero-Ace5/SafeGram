/*
This file is part of SafeGram, a security-focused fork of Telegram Desktop.
Licensed under GNU GPL v3.
*/
#include "ext/safegram_ai.h"

#include "base/weak_ptr.h"
#include "data/data_peer.h"
#include "ext/safegram_archive.h"
#include "ext/safegram_settings.h"
#include "history/history.h"
#include "history/history_item.h"
#include "history/view/history_view_element.h"
#include "lang/lang_keys.h"
#include "settings/settings_common.h"
#include "ui/boxes/confirm_box.h"
#include "ui/boxes/single_choice_box.h"
#include "ui/layers/generic_box.h"
#include "ui/vertical_list.h"
#include "ui/widgets/buttons.h"
#include "ui/widgets/fields/input_field.h"
#include "ui/widgets/labels.h"
#include "ui/wrap/vertical_layout.h"
#include "window/window_session_controller.h"

#include "styles/style_layers.h"
#include "styles/style_settings.h"

#include <QtCore/QFile>
#include <QtCore/QFileInfo>
#include <QtCore/QJsonArray>
#include <QtCore/QJsonDocument>
#include <QtCore/QJsonObject>
#include <QtCore/QUrl>
#include <QtCore/QUrlQuery>
#include <QtGui/QClipboard>
#include <QtGui/QGuiApplication>
#include <QtNetwork/QHttpMultiPart>
#include <QtNetwork/QNetworkAccessManager>
#include <QtNetwork/QNetworkReply>
#include <QtNetwork/QNetworkRequest>

namespace SafeGram {
namespace {

constexpr auto kAiTimeoutMs = 30000;

[[nodiscard]] QString TranslatorProviderLabel(int p) {
	switch (p) {
	case 0: return u"Google Translate (Free)"_q;
	case 1: return u"Lingva (Privacy Frontend)"_q;
	case 2: return u"DeepLX (Custom Endpoint)"_q;
	case 3: return u"OpenAI-Compatible BYOK"_q;
	default: return u"Google Translate (Free)"_q;
	}
}

void ConfigureNoCookieRequest(QNetworkRequest &req) {
	req.setAttribute(
		QNetworkRequest::CookieLoadControlAttribute,
		QNetworkRequest::Manual);
	req.setAttribute(
		QNetworkRequest::CookieSaveControlAttribute,
		QNetworkRequest::Manual);
	req.setTransferTimeout(kAiTimeoutMs);
}

void ShowResultTextBox(
		not_null<Window::SessionController*> controller,
		const QString &title,
		const QString &text) {
	controller->show(Box([=](not_null<Ui::GenericBox*> box) {
		box->setTitle(rpl::single(title));
		const auto container = box->verticalLayout();
		const auto lbl = container->add(
			object_ptr<Ui::FlatLabel>(container, text, st::boxLabel),
			st::boxRowPadding);
		lbl->setSelectable(true);
		box->addLeftButton(rpl::single(u"Copy"_q), [=] {
			if (const auto cb = QGuiApplication::clipboard()) {
				cb->setText(text);
			}
			controller->showToast(u"Copied to clipboard."_q);
		});
		box->addButton(tr::lng_close(), [=] { box->closeBox(); });
	}));
}

void CallOpenAiCompatibleChat(
		not_null<Window::SessionController*> controller,
		const QString &title,
		const QString &systemPrompt,
		const QString &userPrompt) {
	const auto &sg = Settings::Instance();
	auto base = sg.byokEndpoint();
	if (base.isEmpty()) {
		controller->showToast(u"Configure BYOK AI Endpoint under Settings → SafeGram first."_q);
		return;
	}
	while (base.endsWith('/')) {
		base.chop(1);
	}
	const auto endpoint = base.endsWith(u"/chat/completions"_q)
		? base
		: (base + u"/chat/completions"_q);
	const auto model = sg.byokModel().isEmpty()
		? u"gpt-4o-mini"_q
		: sg.byokModel();
	const auto apiKey = ArchiveStore::Instance().secretValue(u"byok_api_key"_q);

	QJsonArray messages;
	messages.append(QJsonObject{
		{ u"role"_q, u"system"_q },
		{ u"content"_q, systemPrompt },
	});
	messages.append(QJsonObject{
		{ u"role"_q, u"user"_q },
		{ u"content"_q, userPrompt },
	});
	const QJsonObject body{
		{ u"model"_q, model },
		{ u"messages"_q, messages },
		{ u"temperature"_q, 0.2 },
	};

	const auto weak = base::make_weak(controller);
	auto *manager = new QNetworkAccessManager();
	QNetworkRequest req{ QUrl(endpoint) };
	ConfigureNoCookieRequest(req);
	req.setHeader(QNetworkRequest::ContentTypeHeader, u"application/json"_q);
	if (!apiKey.isEmpty()) {
		req.setRawHeader("Authorization", ("Bearer " + apiKey).toUtf8());
	}

	controller->showToast(u"Requesting BYOK AI..."_q);
	auto *reply = manager->post(
		req,
		QJsonDocument(body).toJson(QJsonDocument::Compact));
	QObject::connect(reply, &QNetworkReply::finished, [weak, manager, reply, title] {
		const auto err = reply->error();
		const auto data = reply->readAll();
		reply->deleteLater();
		manager->deleteLater();

		const auto ctrl = weak.get();
		if (!ctrl) {
			return;
		}
		if (err != QNetworkReply::NoError) {
			ctrl->showToast(u"BYOK AI request failed."_q);
			return;
		}
		const auto doc = QJsonDocument::fromJson(data);
		const auto choices = doc.object().value(u"choices"_q).toArray();
		const auto content = choices.isEmpty()
			? QString()
			: choices.first().toObject()
				.value(u"message"_q).toObject()
				.value(u"content"_q).toString().trimmed();
		if (content.isEmpty()) {
			ctrl->showToast(u"Empty response from BYOK AI endpoint."_q);
			return;
		}
		ShowResultTextBox(ctrl, title, content);
	});
}

} // namespace

void ShowTranslateMessageBox(
		not_null<Window::SessionController*> controller,
		const QString &sourceText) {
	if (sourceText.trimmed().isEmpty()) {
		controller->showToast(u"Message has no text to translate."_q);
		return;
	}
	const auto &sg = Settings::Instance();
	const auto provider = sg.translatorProvider();
	const auto targetLang = sg.translatorTargetLang();

	if (provider == 3) {
		CallOpenAiCompatibleChat(
			controller,
			u"SafeGram Translation ("_q + targetLang + u")"_q,
			u"Translate the user's message accurately to language code '"_q
				+ targetLang
				+ u"'. Preserve code blocks, URLs, and formatting. Output only the translation."_q,
			sourceText);
		return;
	}

	const auto weak = base::make_weak(controller);
	auto *manager = new QNetworkAccessManager();
	QNetworkReply *reply = nullptr;

	if (provider == 0) {
		QUrl url(u"https://translate.googleapis.com/translate_a/single"_q);
		QUrlQuery q;
		q.addQueryItem(u"client"_q, u"gtx"_q);
		q.addQueryItem(u"sl"_q, u"auto"_q);
		q.addQueryItem(u"tl"_q, targetLang);
		q.addQueryItem(u"dt"_q, u"t"_q);
		q.addQueryItem(u"q"_q, sourceText);
		url.setQuery(q);
		QNetworkRequest req(url);
		ConfigureNoCookieRequest(req);
		reply = manager->get(req);
	} else if (provider == 1) {
		auto host = sg.translatorEndpoint();
		if (host.isEmpty()) {
			host = u"https://lingva.ml"_q;
		}
		while (host.endsWith('/')) {
			host.chop(1);
		}
		const auto encoded = QString::fromLatin1(
			QUrl::toPercentEncoding(sourceText));
		QNetworkRequest req(QUrl(
			host + u"/api/v1/auto/"_q + targetLang + '/' + encoded));
		ConfigureNoCookieRequest(req);
		reply = manager->get(req);
	} else {
		const auto endpoint = sg.translatorEndpoint();
		if (endpoint.isEmpty()) {
			manager->deleteLater();
			controller->showToast(u"Set DeepLX endpoint under Settings → SafeGram → AI & Translate."_q);
			return;
		}
		QNetworkRequest req{ QUrl(endpoint) };
		ConfigureNoCookieRequest(req);
		req.setHeader(QNetworkRequest::ContentTypeHeader, u"application/json"_q);
		const QJsonObject payload{
			{ u"text"_q, sourceText },
			{ u"source_lang"_q, u"AUTO"_q },
			{ u"target_lang"_q, targetLang.toUpper() },
		};
		reply = manager->post(
			req,
			QJsonDocument(payload).toJson(QJsonDocument::Compact));
	}

	controller->showToast(u"Translating..."_q);
	QObject::connect(reply, &QNetworkReply::finished, [weak, manager, reply, provider, targetLang] {
		const auto err = reply->error();
		const auto data = reply->readAll();
		reply->deleteLater();
		manager->deleteLater();

		const auto ctrl = weak.get();
		if (!ctrl) {
			return;
		}
		if (err != QNetworkReply::NoError) {
			ctrl->showToast(u"Translation request failed."_q);
			return;
		}

		QString translated;
		const auto doc = QJsonDocument::fromJson(data);
		if (provider == 0 && doc.isArray()) {
			for (const auto &seg : doc.array().first().toArray()) {
				const auto segArr = seg.toArray();
				if (!segArr.isEmpty()) {
					translated += segArr.first().toString();
				}
			}
		} else if (provider == 1 && doc.isObject()) {
			translated = doc.object().value(u"translation"_q).toString();
		} else if (provider == 2 && doc.isObject()) {
			translated = doc.object().value(u"data"_q).toString();
		}
		translated = translated.trimmed();
		if (translated.isEmpty()) {
			ctrl->showToast(u"Could not parse translation result."_q);
			return;
		}
		ShowResultTextBox(
			ctrl,
			u"SafeGram Translation ("_q + targetLang + u")"_q,
			translated);
	});
}

void ShowByokTranscribeBox(
		not_null<Window::SessionController*> controller,
		const QString &localAudioPath) {
	const auto &sg = Settings::Instance();
	const auto endpoint = sg.byokWhisperEndpoint();
	if (endpoint.isEmpty()) {
		controller->showToast(u"Set BYOK / Local Whisper Endpoint under Settings → SafeGram → AI & Translate."_q);
		return;
	}
	if (localAudioPath.isEmpty() || !QFileInfo::exists(localAudioPath)) {
		controller->showToast(u"Download the voice/audio file locally first."_q);
		return;
	}
	auto *file = new QFile(localAudioPath);
	if (!file->open(QIODevice::ReadOnly)) {
		delete file;
		controller->showToast(u"Could not open local audio file."_q);
		return;
	}

	auto *multiPart = new QHttpMultiPart(QHttpMultiPart::FormDataType);
	QHttpPart modelPart;
	modelPart.setHeader(
		QNetworkRequest::ContentDispositionHeader,
		u"form-data; name=\"model\""_q);
	modelPart.setBody(sg.byokWhisperModel().toUtf8());
	multiPart->append(modelPart);

	QHttpPart filePart;
	filePart.setHeader(
		QNetworkRequest::ContentDispositionHeader,
		u"form-data; name=\"file\"; filename=\"%1\""_q
			.arg(QFileInfo(localAudioPath).fileName()));
	filePart.setBodyDevice(file);
	file->setParent(multiPart);
	multiPart->append(filePart);

	const auto apiKey = ArchiveStore::Instance().secretValue(u"byok_whisper_key"_q);
	const auto weak = base::make_weak(controller);
	auto *manager = new QNetworkAccessManager();
	QNetworkRequest req{ QUrl(endpoint) };
	ConfigureNoCookieRequest(req);
	if (!apiKey.isEmpty()) {
		req.setRawHeader("Authorization", ("Bearer " + apiKey).toUtf8());
	}

	controller->showToast(u"Transcribing audio..."_q);
	auto *reply = manager->post(req, multiPart);
	multiPart->setParent(reply);

	QObject::connect(reply, &QNetworkReply::finished, [weak, manager, reply] {
		const auto err = reply->error();
		const auto data = reply->readAll();
		reply->deleteLater();
		manager->deleteLater();

		const auto ctrl = weak.get();
		if (!ctrl) {
			return;
		}
		if (err != QNetworkReply::NoError) {
			ctrl->showToast(u"Transcription request failed."_q);
			return;
		}
		const auto doc = QJsonDocument::fromJson(data);
		const auto text = doc.isObject()
			? doc.object().value(u"text"_q).toString().trimmed()
			: QString::fromUtf8(data).trimmed();
		if (text.isEmpty()) {
			ctrl->showToast(u"Empty transcription returned."_q);
			return;
		}
		ShowResultTextBox(ctrl, u"SafeGram Transcription"_q, text);
	});
}

void ShowByokSummarizeChatBox(
		not_null<Window::SessionController*> controller,
		not_null<History*> history) {
	const auto peer = history->peer;
	if (!peer->allowsForwarding() || peer->messagesTTL() > 0) {
		controller->showToast(u"AI summarization is blocked on protected or disappearing chats."_q);
		return;
	}
	if (Settings::Instance().byokEndpoint().isEmpty()) {
		controller->showToast(u"Configure BYOK AI Endpoint under Settings → SafeGram → AI & Translate first."_q);
		return;
	}

	QStringList transcript;
	constexpr auto kMaxMsgs = 40;
	for (auto bIt = history->blocks.rbegin();
			bIt != history->blocks.rend() && transcript.size() < kMaxMsgs;
			++bIt) {
		const auto &msgs = (*bIt)->messages;
		for (auto mIt = msgs.rbegin();
				mIt != msgs.rend() && transcript.size() < kMaxMsgs;
				++mIt) {
			const auto item = (*mIt)->data();
			if (!item->isRegular()
				|| item->isService()
				|| item->forbidsSaving()
				|| item->ttlDestroyAt() > 0) {
				continue;
			}
			const auto text = item->originalText().text.trimmed();
			if (!text.isEmpty()) {
				transcript.push_front(
					item->author()->name() + u": "_q + text.left(400));
			}
		}
	}
	if (transcript.isEmpty()) {
		controller->showToast(u"No loaded text messages to summarize."_q);
		return;
	}

	const auto count = int(transcript.size());
	const auto payload = transcript.join(u"\n"_q);
	const auto endpoint = Settings::Instance().byokEndpoint();
	const auto peerName = peer->name();

	controller->show(Ui::MakeConfirmBox({
		.text = rpl::single(
			u"Send the last %1 loaded text messages from \"%2\" to your BYOK AI endpoint (%3) for summarization?"_q
				.arg(count)
				.arg(peerName)
				.arg(endpoint)),
		.confirmed = [=](Fn<void()> close) {
			close();
			CallOpenAiCompatibleChat(
				controller,
				u"Summary: "_q + peerName,
				u"Summarize the following chat excerpt into concise bullet points highlighting key decisions, questions, and action items."_q,
				payload);
		},
		.confirmText = rpl::single(u"Summarize"_q),
	}));
}

void ShowByokConfigBox(not_null<Window::SessionController*> controller) {
	const auto &sg = Settings::Instance();
	auto &archive = ArchiveStore::Instance();

	controller->show(Box([=](not_null<Ui::GenericBox*> box) {
		box->setTitle(rpl::single(u"AI, Translation & Whisper (BYOK)"_q));
		const auto container = box->verticalLayout();

		const auto provVar = box->lifetime().make_state<int>(
			sg.translatorProvider());
		const auto provLabel = box->lifetime().make_state<rpl::variable<QString>>(
			TranslatorProviderLabel(*provVar));
		const auto provBtn = ::Settings::AddButtonWithLabel(
			container,
			rpl::single(u"Translator Provider"_q),
			provLabel->value(),
			st::settingsButtonNoIcon);
		provBtn->addClickHandler([=] {
			controller->show(Box([=](not_null<Ui::GenericBox*> b) {
				SingleChoiceBox(b, {
					.title = rpl::single(u"Translator Provider"_q),
					.options = {
						TranslatorProviderLabel(0),
						TranslatorProviderLabel(1),
						TranslatorProviderLabel(2),
						TranslatorProviderLabel(3),
					},
					.initialSelection = *provVar,
					.callback = [=](int idx) {
						*provVar = std::clamp(idx, 0, 3);
						*provLabel = TranslatorProviderLabel(*provVar);
					},
				});
			}));
		});

		const auto targetLangField = container->add(
			object_ptr<Ui::InputField>(
				container,
				st::defaultInputField,
				rpl::single(u"Target language code (e.g. en, es, hi, ru)"_q),
				sg.translatorTargetLang()),
			st::boxRowPadding);
		Ui::AddSkip(container);

		const auto transUrlField = container->add(
			object_ptr<Ui::InputField>(
				container,
				st::defaultInputField,
				rpl::single(u"Custom Lingva / DeepLX URL (optional)"_q),
				sg.translatorEndpoint()),
			st::boxRowPadding);
		Ui::AddSkip(container);

		const auto byokUrlField = container->add(
			object_ptr<Ui::InputField>(
				container,
				st::defaultInputField,
				rpl::single(u"BYOK AI Base URL (e.g. http://localhost:11434/v1)"_q),
				sg.byokEndpoint()),
			st::boxRowPadding);
		Ui::AddSkip(container);

		const auto byokModelField = container->add(
			object_ptr<Ui::InputField>(
				container,
				st::defaultInputField,
				rpl::single(u"BYOK AI Model (e.g. gpt-4o-mini / llama3.2)"_q),
				sg.byokModel()),
			st::boxRowPadding);
		Ui::AddSkip(container);

		const auto byokKeyField = container->add(
			object_ptr<Ui::InputField>(
				container,
				st::defaultInputField,
				rpl::single(u"BYOK AI API Key (stored encrypted in SGA2 archive)"_q),
				archive.secretValue(u"byok_api_key"_q)),
			st::boxRowPadding);
		Ui::AddSkip(container);

		const auto whisperUrlField = container->add(
			object_ptr<Ui::InputField>(
				container,
				st::defaultInputField,
				rpl::single(u"Whisper Endpoint (e.g. http://localhost:8080/inference)"_q),
				sg.byokWhisperEndpoint()),
			st::boxRowPadding);
		Ui::AddSkip(container);

		const auto whisperModelField = container->add(
			object_ptr<Ui::InputField>(
				container,
				st::defaultInputField,
				rpl::single(u"Whisper Model (default: whisper-1)"_q),
				sg.byokWhisperModel()),
			st::boxRowPadding);
		Ui::AddSkip(container);

		const auto whisperKeyField = container->add(
			object_ptr<Ui::InputField>(
				container,
				st::defaultInputField,
				rpl::single(u"Whisper API Key (optional, stored encrypted)"_q),
				archive.secretValue(u"byok_whisper_key"_q)),
			st::boxRowPadding);

		box->addButton(tr::lng_settings_save(), [=] {
			auto &s = Settings::Instance();
			s.setTranslatorProvider(*provVar);
			s.setTranslatorTargetLang(targetLangField->getLastText());
			s.setTranslatorEndpoint(transUrlField->getLastText());
			s.setByokEndpoint(byokUrlField->getLastText());
			s.setByokModel(byokModelField->getLastText());
			s.setByokWhisperEndpoint(whisperUrlField->getLastText());
			s.setByokWhisperModel(whisperModelField->getLastText());
			ArchiveStore::Instance().setSecretValue(
				u"byok_api_key"_q,
				byokKeyField->getLastText().trimmed());
			ArchiveStore::Instance().setSecretValue(
				u"byok_whisper_key"_q,
				whisperKeyField->getLastText().trimmed());
			box->closeBox();
			controller->showToast(u"AI & Translator settings saved."_q);
		});
		box->addButton(tr::lng_cancel(), [=] { box->closeBox(); });
	}));
}

} // namespace SafeGram
