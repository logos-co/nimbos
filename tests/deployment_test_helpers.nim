# nimbos
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

## Shared fixtures for the tests of the deployment settings.

{.push raises: [], gcsafe.}

import
  ../logos_chain/core/types,
  ../logos_chain/deployment/deployment_settings

func withEras*(
    ds: DeploymentSettings, entries: openArray[EraEntry]): DeploymentSettings =
  ## `ds` with the era schedule of `entries`.
  var res = ds
  res.eras = EraSchedule.init(
    entries, blockId(ds.genesisState.header),
    ds.eras.start_time_of_era(0)).expect("valid records")
  res

func withRecord*(
    ds: DeploymentSettings, record: EraParameters): DeploymentSettings =
  ## `ds` with `record` as the record of era 0.
  ds.withEras([(0'u32, record)])

{.pop.}
