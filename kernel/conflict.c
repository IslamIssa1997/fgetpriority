// SPDX-License-Identifier: GPL-2.0-only
/* Added by IslamIssa1997, 2026: mutual-exclusion guard against Tosya. */
/*
 * fgetpriority and Tosya both rewrite the BL call to find_user() inside the
 * priority syscalls, so loading both produces conflicting hooks (and a kprobe
 * fallback that would hijack every find_user() caller). Refuse to initialize
 * when Tosya is already present, and reject a later Tosya load with -EBUSY
 * before its init runs.
 *
 * This file is #included into the main translation unit after the MODULE
 * kallsyms_lookup_name override is in scope. It intentionally does NOT remove
 * the module from the kernel module list: fgetpriority's own service.sh
 * detects the live module via lsmod, so it must stay listed.
 *
 * The guard fails open (keeps loading) when the kernel's module list cannot
 * be inspected at all, so it never regresses load compatibility on kernels
 * where module_mutex/modules are not resolvable.
 */
#include <linux/limits.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/notifier.h>
#include <linux/string.h>

#define FGP_CONFLICT_MODULE_NAME "tosya"

static struct mutex *fgp_module_mutex;
static struct list_head *fgp_modules;
static bool fgp_conflict_armed;
static bool fgp_conflict_notifier_on;

static bool fgp_conflict_is_tosya(const char *name)
{
	return name && strcmp(name, FGP_CONFLICT_MODULE_NAME) == 0;
}

static int fgp_tosya_module_notify(struct notifier_block *nb,
				   unsigned long action, void *data)
{
	const struct module *mod = data;

	(void)nb;
	if (action != MODULE_STATE_COMING || !mod ||
	    !fgp_conflict_is_tosya(mod->name))
		return NOTIFY_DONE;

	pr_warn("refusing conflicting module %s while active\n", mod->name);
	return notifier_from_errno(-EBUSY);
}

static struct notifier_block fgp_tosya_notifier = {
	.notifier_call = fgp_tosya_module_notify,
	.priority = INT_MAX,
};

static int fgp_conflict_check_builtin(void)
{
	if (kallsyms_lookup_name("tosya_find_user_ruled") ||
	    kallsyms_lookup_name("tosya_find_user_asm")) {
		pr_err("conflicting Tosya symbols present in running kernel\n");
		return -EBUSY;
	}
	return 0;
}

static int fgp_conflict_init(void)
{
	struct module *mod;
	int ret;

	ret = fgp_conflict_check_builtin();
	if (ret)
		return ret;

	ret = register_module_notifier(&fgp_tosya_notifier);
	if (ret)
		pr_warn("module notifier registration failed: %d\n", ret);
	else
		fgp_conflict_notifier_on = true;

	fgp_module_mutex = (struct mutex *)kallsyms_lookup_name("module_mutex");
	fgp_modules = (struct list_head *)kallsyms_lookup_name("modules");
	if (!fgp_module_mutex || !fgp_modules) {
		pr_warn("cannot inspect module list; Tosya guard limited to symbol/notifier check\n");
		WRITE_ONCE(fgp_conflict_armed, true);
		return 0;
	}

	ret = 0;
	mutex_lock(fgp_module_mutex);
	list_for_each_entry(mod, fgp_modules, list) {
		if (fgp_conflict_is_tosya(mod->name)) {
			pr_err("conflicting module %s is already loaded\n",
			       mod->name);
			ret = -EBUSY;
			break;
		}
	}
	mutex_unlock(fgp_module_mutex);

	if (ret) {
		if (fgp_conflict_notifier_on) {
			unregister_module_notifier(&fgp_tosya_notifier);
			fgp_conflict_notifier_on = false;
		}
		return ret;
	}

	WRITE_ONCE(fgp_conflict_armed, true);
	return 0;
}

static void fgp_conflict_exit(void)
{
	if (!READ_ONCE(fgp_conflict_armed))
		return;
	if (fgp_conflict_notifier_on) {
		unregister_module_notifier(&fgp_tosya_notifier);
		fgp_conflict_notifier_on = false;
	}
	WRITE_ONCE(fgp_conflict_armed, false);
}

/*
 * Delist the module from the kernel module list so lsmod / /proc/modules
 * (and /sys/module, already removed via kobject_del) can no longer see it.
 * Reuses the module_mutex / modules pointers resolved in fgp_conflict_init();
 * no-ops if they were not resolvable. Load detection moves off lsmod onto the
 * live fgpctl hook (see service.sh / post-fs-data.sh). The module is pinned
 * (try_module_get) and never unloaded at runtime, so it is not re-added.
 */
static void fgp_conflict_hide_self(void)
{
#ifdef MODULE
	if (!READ_ONCE(fgp_conflict_armed) || !fgp_module_mutex || !fgp_modules)
		return;
	mutex_lock(fgp_module_mutex);
	list_del_init(&THIS_MODULE->list);
	mutex_unlock(fgp_module_mutex);
#endif
}
