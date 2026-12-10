#ifndef ZIRAN_MESH_H
#define ZIRAN_MESH_H

#include "zx/runtime.h"

ZxValue zx_mesh_start_account_request(ZxRuntime *r, ZxValue options, ZxValue request,
                                      ZxValue host);

#endif
