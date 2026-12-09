// SPDX-FileCopyrightText: Copyright (C) 2013-2026 Software Radio Systems Limited
// SPDX-License-Identifier: AGPL-3.0-or-later

#ifndef SRSRAN_CONFIG_FILE_H
#define SRSRAN_CONFIG_FILE_H

#include "common.h"
#include "srsran/phy/common/phy_common.h"
#include <cstdlib>
#include <fstream>
#ifndef _WIN32
#include <pwd.h>
#include <sys/types.h>
#include <unistd.h>
#endif

bool config_exists(std::string& filename, std::string default_name)
{
  std::ifstream conf(filename.c_str(), std::ios::in);
  if (conf.fail()) {
#ifdef _WIN32
    const char* appdata = std::getenv("APPDATA");
    const std::string fallback = appdata ? std::string(appdata) + "/srsran/" + default_name : default_name;
    printf("Couldn't open %s, trying %s\n", filename.c_str(), fallback.c_str());
    filename = fallback;
    conf.open(filename.c_str());
    return conf.good();
#else
    // try config folder instead
    const char* homedir = NULL;
    char        full_path[256];
    ZERO_OBJECT(full_path);
    if ((homedir = getenv("HOME")) == NULL) {
      homedir = getpwuid(getuid())->pw_dir;
    }
    if (!homedir) {
      homedir = ".";
    }
    snprintf(full_path, sizeof(full_path), "%s/.config/srsran/%s", homedir, default_name.c_str());
    printf("Couldn't open %s, trying %s\n", filename.c_str(), full_path);
    filename = std::string(full_path);

    // try to open again
    conf.open(filename.c_str());
    if (conf.fail()) {
      // Last chance, try to find file in /etc/srsran
      ZERO_OBJECT(full_path);
      snprintf(full_path, sizeof(full_path), "/etc/srsran/%s", default_name.c_str());
      printf("Couldn't open %s either, trying %s\n", filename.c_str(), full_path);
      filename = std::string(full_path);

      // try to open again
      conf.open(filename.c_str());
      if (conf.fail()) {
        return false;
      }
    }
#endif
  }
  return true;
}

#endif // SRSRAN_CONFIG_FILE_H
