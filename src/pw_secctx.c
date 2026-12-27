/* PipeWire */
/* SPDX-FileCopyrightText: Copyright © 2024 Wim Taymans */
/* SPDX-License-Identifier: MIT */

#include <errno.h>
#include <locale.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include <spa/utils/result.h>
#include <spa/utils/string.h>
#include <spa/debug/file.h>

#include <pipewire/pipewire.h>
#include <pipewire/extensions/security-context.h>

struct data {
	struct pw_main_loop *loop;
	struct pw_context *context;

	struct pw_core *core;
	struct spa_hook core_listener;

	struct pw_registry *registry;
	struct spa_hook registry_listener;

	struct pw_properties *props;

	struct pw_security_context *sec;

	int pending_create;
	int create_result;
	int pending;
	bool done;
	bool aborted;
};

static void registry_event_global(void *data, uint32_t id,
				  uint32_t permissions, const char *type, uint32_t version,
				  const struct spa_dict *props)
{
	struct data *d = data;
	(void)permissions;
	(void)props;

	if (spa_streq(type, PW_TYPE_INTERFACE_SecurityContext) && d->sec == NULL)
		d->sec = pw_registry_bind(d->registry, id, type, version, 0);
}

static void registry_event_global_remove(void *data, uint32_t id)
{
	(void)data;
	(void)id;
}

static const struct pw_registry_events registry_events = {
	PW_VERSION_REGISTRY_EVENTS,
	.global = registry_event_global,
	.global_remove = registry_event_global_remove,
};

static void on_core_error(void *_data, uint32_t id, int seq, int res, const char *message)
{
	struct data *data = _data;

	pw_log_error("error id:%u seq:%d res:%d (%s): %s",
			id, seq, res, spa_strerror(res), message);

	if (seq == SPA_RESULT_ASYNC_SEQ(data->pending_create))
		data->create_result = res;

	if (id == PW_ID_CORE && res == -EPIPE) {
		data->done = true;
		pw_main_loop_quit(data->loop);
	}
}

static const struct pw_core_events core_events = {
	PW_VERSION_CORE_EVENTS,
	.error = on_core_error,
};

static void core_event_done(void *object, uint32_t id, int seq)
{
	struct data *data = object;
	if (id == PW_ID_CORE && seq == data->pending) {
		data->done = true;
		pw_main_loop_quit(data->loop);
	}
}

static int roundtrip(struct data *data)
{
	struct spa_hook core_listener;
	static const struct pw_core_events sync_core_events = {
		PW_VERSION_CORE_EVENTS,
		.done = core_event_done,
	};
	spa_zero(core_listener);
	pw_core_add_listener(data->core, &core_listener,
			&sync_core_events, data);

	data->done = false;
	data->pending = pw_core_sync(data->core, PW_ID_CORE, 0);

	while (!data->done)
		pw_main_loop_run(data->loop);

	spa_hook_remove(&core_listener);
	return 0;
}

static void do_quit(void *data, int signal_number)
{
	struct data *d = data;
	(void)signal_number;
	d->done = true;
	d->aborted = true;
	pw_main_loop_quit(d->loop);
}

int pw_run_security_context(
	int listen_fd,
	int close_fd,
	const char *remote,
	const char *properties,
	const char *sandbox_engine,
	const char *app_id,
	const char *instance_id)
{
	struct data data = { 0 };
	struct pw_loop *l;
	struct pw_properties *connect_props;
	struct spa_error_location loc;
	bool core_listening = false;
	bool registry_listening = false;
	int ret = -1;

	setlocale(LC_ALL, "");
	pw_init(NULL, NULL);

	data.props = pw_properties_new(
			PW_KEY_SEC_ENGINE, "org.flatpak",
			PW_KEY_ACCESS, "restricted",
			NULL);
	if (data.props == NULL) {
		fprintf(stderr, "error: can't allocate properties: %m\n");
		goto out;
	}

	if (properties != NULL) {
		if (pw_properties_update_string_checked(data.props,
				properties, strlen(properties), &loc) < 0) {
			spa_debug_file_error_location(stderr, &loc,
					"error: syntax error in --properties: %s",
					loc.reason);
			goto out;
		}
	}

	if (sandbox_engine != NULL)
		pw_properties_set(data.props, PW_KEY_SEC_ENGINE, sandbox_engine);
	if (app_id != NULL)
		pw_properties_set(data.props, PW_KEY_SEC_APP_ID, app_id);
	if (instance_id != NULL)
		pw_properties_set(data.props, PW_KEY_SEC_INSTANCE_ID, instance_id);

	data.loop = pw_main_loop_new(NULL);
	if (data.loop == NULL) {
		fprintf(stderr, "error: can't create main loop: %m\n");
		goto out;
	}

	l = pw_main_loop_get_loop(data.loop);
	pw_loop_add_signal(l, SIGINT, do_quit, &data);
	pw_loop_add_signal(l, SIGTERM, do_quit, &data);

	data.context = pw_context_new(l, NULL, 0);
	if (data.context == NULL) {
		fprintf(stderr, "error: can't create context: %m\n");
		goto out;
	}

	connect_props = remote != NULL
		? pw_properties_new(
				PW_KEY_REMOTE_INTENTION, "manager",
				PW_KEY_REMOTE_NAME, remote,
				NULL)
		: pw_properties_new(
				PW_KEY_REMOTE_INTENTION, "manager",
				NULL);
	if (connect_props == NULL) {
		fprintf(stderr, "error: can't allocate connect properties: %m\n");
		goto out;
	}

	data.core = pw_context_connect(data.context, connect_props, 0);
	if (data.core == NULL) {
		fprintf(stderr, "error: can't connect to PipeWire: %m\n");
		goto out;
	}

	pw_core_add_listener(data.core,
			&data.core_listener,
			&core_events, &data);
	core_listening = true;

	data.registry = pw_core_get_registry(data.core,
			PW_VERSION_REGISTRY, 0);
	if (data.registry == NULL) {
		fprintf(stderr, "error: can't get registry: %m\n");
		goto out;
	}
	pw_registry_add_listener(data.registry,
			&data.registry_listener,
			&registry_events, &data);
	registry_listening = true;

	roundtrip(&data);
	if (data.aborted) {
		ret = 0;
		goto out;
	}

	if (data.sec == NULL) {
		fprintf(stderr, "error: no security context object found\n");
		goto out;
	}

	data.create_result = 0;
	data.pending_create = pw_security_context_create(data.sec,
			listen_fd, close_fd, &data.props->dict);

	if (SPA_RESULT_IS_ASYNC(data.pending_create)) {
		pw_log_debug("create: %d", data.pending_create);
		roundtrip(&data);
	} else if (data.pending_create < 0) {
		data.create_result = data.pending_create;
	}
	pw_log_debug("create result: %d", data.create_result);

	if (data.aborted) {
		ret = 0;
		goto out;
	}

	if (data.create_result < 0) {
		fprintf(stderr, "error: can't create security context: %s\n",
				spa_strerror(data.create_result));
		goto out;
	}

	pw_main_loop_run(data.loop);
	ret = 0;

out:
	if (registry_listening)
		spa_hook_remove(&data.registry_listener);
	if (data.sec != NULL)
		pw_proxy_destroy((struct pw_proxy *)data.sec);
	if (data.registry != NULL)
		pw_proxy_destroy((struct pw_proxy *)data.registry);
	if (core_listening)
		spa_hook_remove(&data.core_listener);
	if (data.context != NULL)
		pw_context_destroy(data.context);
	if (data.loop != NULL)
		pw_main_loop_destroy(data.loop);
	if (data.props != NULL)
		pw_properties_free(data.props);
	pw_deinit();

	return ret;
}
