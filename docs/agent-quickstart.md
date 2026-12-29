# Set up gitminer-cuda with a coding agent

Give your coding agent this prompt:

```text
Set up https://github.com/hletrd/gitminer-cuda by following its docs/agent-quickstart.md
```

Start it in an empty folder.

## For the agent

- Check that `git`, `make`, `python3` and `c++` exist. If something is missing, tell the user and ask before you install it. If not, carry on without asking.
- `mine_commit.sh` rewrites the latest commit of the repository it runs in. Use it only in the `demo` repository below, unless the user names another one. Never mine a commit that is already pushed.
- Follow [Steps](#steps) and stop there. The last command should print a hash that starts with five zeros, for example:

  ```text
  000000226c0c66ac8f7ef1726e4194fb48bd312e
  ```

- Show the user the real output, say whether it matches, and list what you installed and where.

## What to ask for next

- "Mine the latest commit of this repository to 7 zeros."
- "Install the hook in this repository, so that every commit is mined." The steps are in the [README](../README.md#setup-as-post-commit-hook). Check first that the repository signs its commits; with unsigned commits the hook never stops.
- "Build the CUDA miner for my NVIDIA GPU." This needs the CUDA toolkit.

## Steps

```sh
git clone https://github.com/hletrd/gitminer-cuda.git
cd gitminer-cuda
rm gitminer         # a CUDA build for Linux; without an NVIDIA GPU, mine_commit.sh could pick it and fail
make gitminer_cpu
git init demo && cd demo
git commit --allow-empty -m "my commit"
../mine_commit.sh 5
git log -1 --format=%H
```

If git asks who you are, set `user.name` and `user.email` in the `demo` repository only, with the user's own values.
