import "./nav.css";

const Navbar = function nav() {
  return (
    <>
      <nav id="navBar" class="navbar navbar-expand-lg bg-body-tertiary">
        <div class="container-fluid  align-items-center">
          {/* Left side */}
          <div class="d-flex align-items-center">
            <a class="navbar-brand me-4" href="#">Shark</a>
            <a class="nav-link active" aria-current="page" href="#">Home</a>
          </div>

          {/* Right side */}
          <div class="d-flex">
            <button class="btn btn-success me-3">Start Capture</button>
            <button class="btn btn-danger">Download PCAP</button>
          </div>
        </div>
      </nav>
    </>
  );
};

export default Navbar;
