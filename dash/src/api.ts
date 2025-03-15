const apiHost = import.meta.env.PUBLIC_APIHOST;

async function getProjects(token: string) {
  try {
    const res = await fetch(`${apiHost}/projects`, {
      headers: {
        'Authorization': `bearer ${token}`
      }
    });

    if (!res.ok) {
      throw Error(`not ok response: ${res.ok} | ${await res.text()}`)
    }

    const data = await res.json();

    console.log(data)

  } catch (e) {
    console.log(e)
  }
}

export { getProjects }