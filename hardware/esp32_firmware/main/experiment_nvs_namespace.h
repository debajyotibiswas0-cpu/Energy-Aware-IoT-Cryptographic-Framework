#ifndef IV_A_EXPERIMENT_NVS_NAMESPACE_H
#define IV_A_EXPERIMENT_NVS_NAMESPACE_H

#include "sdkconfig.h"

#if defined(CONFIG_IV_G_RECOVERY_ISOLATED_TEST)
#define IV_A_ACTIVE_NVS_NAMESPACE "iv_a_test"
#else
#define IV_A_ACTIVE_NVS_NAMESPACE "iv_a"
#endif

#endif
